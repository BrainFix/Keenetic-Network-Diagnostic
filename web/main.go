// KND development dashboard. No third-party deps. Only loopback HTTP; use SSH forwarding.
package main

import (
 "bufio"
 "context"
 "crypto/rand"
 "crypto/subtle"
 "embed"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "io/fs"
 "log"
 "net"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "sort"
 "strings"
 "sync"
 "time"
)

//go:embed static/*
var content embed.FS

type dashboard struct {
 base, cli, secret, host string
 commands sync.Mutex
}
type action struct {
 Action string `json:"action"`
 Scope string `json:"scope"`
 PCAP bool `json:"pcap"`
 Depth int `json:"depth"`
 LAN string `json:"lan"`
 WAN string `json:"wan"`
}
func validInterface(s string) bool {
 if len(s)<1 || len(s)>15 { return false }
 for _,c:=range s {if !((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'){return false}}
 return true
}
func arguments(a action) ([]string,error) {
 switch a.Action {
 case "start":
  if a.Scope!="all" {ip:=net.ParseIP(a.Scope); if ip==nil || ip.To4()==nil || strings.Contains(a.Scope,":") {return nil,errors.New("Укажи all или IPv4")}}
  switch a.Depth {case 5,10,15,30: default:return nil,errors.New("Недопустимая глубина")}
  if !validInterface(a.LAN)||!validInterface(a.WAN)||a.LAN==a.WAN {return nil,errors.New("Проверь интерфейсы")}
  capMode:="0";if a.PCAP {capMode="1"}
  return []string{"start",a.Scope,capMode,fmt.Sprint(a.Depth),a.LAN,a.WAN},nil
 case "mark":return []string{"mark"},nil
 case "restart":return []string{"mark","restart"},nil
 case "recovered":return []string{"mark","recovered"},nil
 case "stop":return []string{"stop"},nil
 default:return nil,errors.New("Неизвестная команда")
 }
}
func (d *dashboard) command(ctx context.Context,args ...string)(string,error){
 c:=exec.CommandContext(ctx,d.cli,args...)
 c.Env=[]string{"PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin","LANG=C"}
 out,err:=c.CombinedOutput()
 if len(out)>65536 {out=out[:65536]}
 return strings.TrimSpace(string(out)),err
}
func writeJSON(w http.ResponseWriter,status int,v any){
 w.Header().Set("Content-Type","application/json; charset=utf-8");w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)
}
func (d *dashboard) secure(next http.Handler) http.Handler {
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  w.Header().Set("X-Content-Type-Options","nosniff")
  w.Header().Set("X-Frame-Options","DENY")
  w.Header().Set("Referrer-Policy","no-referrer")
  w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
  ip,_,err:=net.SplitHostPort(r.RemoteAddr)
  if err!=nil || net.ParseIP(ip)==nil || !net.ParseIP(ip).IsLoopback() || r.Host!=d.host {http.Error(w,"Forbidden",http.StatusForbidden);return}
  u,p,ok:=r.BasicAuth()
  if !ok || u!="knd" || subtle.ConstantTimeCompare([]byte(p),[]byte(d.secret))!=1 {
   w.Header().Set("WWW-Authenticate",`Basic realm="KND", charset="UTF-8"`);http.Error(w,"Unauthorized",http.StatusUnauthorized);return
  }
  if r.Method!="GET" && r.Method!="HEAD" {
   // Cross-origin browsers cannot send this custom header absent CORS approval.
   if r.Method!="POST" || r.Header.Get("X-KND-Action")!="1" || r.Header.Get("Origin")!="http://"+d.host {http.Error(w,"Forbidden",http.StatusForbidden);return}
  }
  next.ServeHTTP(w,r)
 })
}
func (d *dashboard) status(w http.ResponseWriter,r *http.Request){
 if r.Method!="GET"{http.Error(w,"Method",405);return}
 ctx,cancel:=context.WithTimeout(r.Context(),8*time.Second);defer cancel()
 out,err:=d.command(ctx,"status")
 _,archErr:=os.Stat(filepath.Join(d.base,"knd-incident.tar.gz"))
 _,activeErr:=os.Stat(filepath.Join(d.base,"active"))
 writeJSON(w,200,map[string]any{"output":out,"ok":err==nil,"archive":archErr==nil&&os.IsNotExist(activeErr),"active":activeErr==nil})
}
func (d *dashboard) act(w http.ResponseWriter,r *http.Request){
 if r.Method!="POST" {http.Error(w,"Method",405);return}
 if !strings.HasPrefix(r.Header.Get("Content-Type"),"application/json") {http.Error(w,"Content type",415);return}
 r.Body=http.MaxBytesReader(w,r.Body,4096)
 dec:=json.NewDecoder(r.Body);dec.DisallowUnknownFields()
 var a action
 if dec.Decode(&a)!=nil {writeJSON(w,400,map[string]any{"error":"Неверный запрос"});return}
 var extra any;if dec.Decode(&extra)!=io.EOF {writeJSON(w,400,map[string]any{"error":"Неверный формат"});return}
 args,err:=arguments(a);if err!=nil{writeJSON(w,400,map[string]any{"error":err.Error()});return}
 if !d.commands.TryLock(){writeJSON(w,409,map[string]any{"error":"Другая команда выполняется"});return};defer d.commands.Unlock()
 // Stop can wait for packaging; keep it independent of browser cancellation.
 ctx,cancel:=context.WithTimeout(context.Background(),110*time.Second);defer cancel()
 out,err:=d.command(ctx,args...)
 if err!=nil {writeJSON(w,409,map[string]any{"error":out,"detail":"Команда не завершилась успешно"});return}
 writeJSON(w,200,map[string]any{"output":out})
}
func latestJSON(base string) json.RawMessage {
 files,_:=filepath.Glob(filepath.Join(base,"session","segments","seg-*","mihomo.jsonl"))
 sort.Sort(sort.Reverse(sort.StringSlice(files)))
 for _,p:=range files {
  f,err:=os.Open(p);if err!=nil{continue}
  sc:=bufio.NewScanner(io.LimitReader(f,2<<20));sc.Buffer(make([]byte,4096),1<<20)
  var last json.RawMessage
  for sc.Scan(){b:=sc.Bytes();if json.Valid(b){last=append(last[:0],b...)}}
  f.Close()
  if len(last)>0 {return last}
 }
 return json.RawMessage(`null`)
}
func (d *dashboard) connections(w http.ResponseWriter,r *http.Request){
 if r.Method!="GET"{http.Error(w,"Method",405);return}
 writeJSON(w,200,latestJSON(d.base))
}
func (d *dashboard) archive(w http.ResponseWriter,r *http.Request){
 if r.Method!="GET" && r.Method!="HEAD"{http.Error(w,"Method",405);return}
 if _,err:=os.Stat(filepath.Join(d.base,"active"));!os.IsNotExist(err){http.Error(w,"Archive not ready",409);return}
 p:=filepath.Join(d.base,"knd-incident.tar.gz")
 f,err:=os.Open(p);if err!=nil{http.NotFound(w,r);return};defer f.Close()
 st,err:=f.Stat();if err!=nil||!st.Mode().IsRegular(){http.NotFound(w,r);return}
 w.Header().Set("Content-Disposition",`attachment; filename="knd-incident.tar.gz"`)
 w.Header().Set("Content-Type","application/gzip")
 http.ServeContent(w,r,"knd-incident.tar.gz",st.ModTime(),f)
}
func (d *dashboard) handler() http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("/api/status",d.status);mux.HandleFunc("/api/action",d.act)
 mux.HandleFunc("/api/connections",d.connections);mux.HandleFunc("/archive",d.archive)
 sub,_:=fs.Sub(content,"static")
 mux.Handle("/",http.FileServer(http.FS(sub)))
 return d.secure(mux)
}
func createToken(path string) error{
 b:=make([]byte,24);if _,err:=rand.Read(b);err!=nil{return err}
 f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if err!=nil{return err}
 _,err=fmt.Fprintln(f,hex.EncodeToString(b));closeErr:=f.Close()
 if err!=nil{return err};return closeErr
}
func main(){
 const base="/opt/knd"
 tokenPath:=filepath.Join(base,"web-token")
 if len(os.Args)>1&&os.Args[1]=="init-token"{
  if err:=createToken(tokenPath);err!=nil{log.Fatal(err)}
  fmt.Println("Password created in /opt/knd/web-token; username knd");return
 }
 flagSet:=flag.NewFlagSet("serve",flag.ExitOnError)
 address:=flagSet.String("listen","127.0.0.1:8088","loopback only")
 args:=os.Args[1:];if len(args)>0&&args[0]=="serve"{args=args[1:]}
 _=flagSet.Parse(args)
 ip,_,err:=net.SplitHostPort(*address)
 if err!=nil||ip!="127.0.0.1"{log.Fatal("only 127.0.0.1 is allowed; use SSH forwarding")}
 st,err:=os.Lstat(tokenPath);if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0{log.Fatal("run knd-web init-token; file must be private")}
 b,err:=os.ReadFile(tokenPath);if err!=nil{log.Fatal(err)}
 secret:=strings.TrimSpace(string(b));decoded,err:=hex.DecodeString(secret);if err!=nil||len(decoded)!=24{log.Fatal("Invalid web-token")}
 d:=&dashboard{base:base,cli:"/opt/bin/kndctl",secret:secret,host:*address}
 srv:=&http.Server{Addr:*address,Handler:d.handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:12*time.Second,WriteTimeout:120*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192}
 log.Print("KND listening on loopback; SSH tunnel required")
 log.Fatal(srv.ListenAndServe())
}
