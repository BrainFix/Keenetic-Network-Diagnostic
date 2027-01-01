// KND development dashboard. LAN HTTPS or loopback HTTP via SSH forwarding.
package main

import (
 "bufio"
 "context"
 "crypto/subtle"
 "embed"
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
 lan *net.IPNet
 verifier *passwordVerifier
}
type action struct {
 Action string `json:"action"`
 Scope string `json:"scope"`
 PCAP bool `json:"pcap"`
 Depth int `json:"depth"`
 Budget int `json:"budget"`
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
  if a.Budget==0{a.Budget=512}
  switch a.Budget{case 256,512,1024: default:return nil,errors.New("Недопустимый лимит записи")}
  if a.LAN==""{a.LAN="auto"};if a.WAN==""{a.WAN="auto"}
  if !validInterface(a.LAN)||!validInterface(a.WAN)||(a.LAN==a.WAN&&a.LAN!="auto") {return nil,errors.New("Проверь интерфейсы")}
  capMode:="0";if a.PCAP {capMode="1"}
  return []string{"start",a.Scope,capMode,fmt.Sprint(a.Depth),a.LAN,a.WAN,fmt.Sprint(a.Budget)},nil
 case "mark":return []string{"mark"},nil
 case "stop":return []string{"stop","--async"},nil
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
  peer:=net.ParseIP(ip)
  if err!=nil || peer==nil || r.Host!=d.host {http.Error(w,"Forbidden",http.StatusForbidden);return}
  scheme:="http"
  if d.lan!=nil {
   if r.TLS==nil || peer.To4()==nil || !d.lan.Contains(peer) {http.Error(w,"Forbidden",http.StatusForbidden);return}
   scheme="https"
  } else if !peer.IsLoopback() {http.Error(w,"Forbidden",http.StatusForbidden);return}
  u,p,ok:=r.BasicAuth()
  valid:=false
  if ok && u=="knd" {
   if d.verifier!=nil {valid=d.verifier.verify(p)} else {valid=subtle.ConstantTimeCompare([]byte(p),[]byte(d.secret))==1}
  }
  if !valid {
   w.Header().Set("WWW-Authenticate",`Basic realm="KND", charset="UTF-8"`);http.Error(w,"Unauthorized",http.StatusUnauthorized);return
  }
  if r.Method!="GET" && r.Method!="HEAD" {
   // Cross-origin browsers cannot send this custom header absent CORS approval.
   if r.Method!="POST" || r.Header.Get("X-KND-Action")!="1" || r.Header.Get("Origin")!=scheme+"://"+d.host {http.Error(w,"Forbidden",http.StatusForbidden);return}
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
 _,rawErr:=os.Stat(filepath.Join(d.base,"session"))
 writeJSON(w,200,map[string]any{"output":out,"ok":err==nil,"archive":archErr==nil&&os.IsNotExist(activeErr),"active":activeErr==nil,"raw":rawErr==nil})
}
func (d *dashboard) act(w http.ResponseWriter,r *http.Request){
 if r.Method!="POST" {http.Error(w,"Method",405);return}
 if !strings.HasPrefix(r.Header.Get("Content-Type"),"application/json") {http.Error(w,"Content type",415);return}
 r.Body=http.MaxBytesReader(w,r.Body,4096)
 dec:=json.NewDecoder(r.Body);dec.DisallowUnknownFields()
 var a action
 if dec.Decode(&a)!=nil {writeJSON(w,400,map[string]any{"error":"Неверный запрос"});return}
 var extra any;if dec.Decode(&extra)!=io.EOF {writeJSON(w,400,map[string]any{"error":"Неверный формат"});return}
 if a.Action!="delete-archive" {if _,err:=arguments(a);err!=nil{writeJSON(w,400,map[string]any{"error":err.Error()});return}}
 if !d.commands.TryLock(){writeJSON(w,409,map[string]any{"error":"Другая команда выполняется"});return};defer d.commands.Unlock()
 if a.Action=="delete-archive" {
  if _,err:=os.Stat(filepath.Join(d.base,"active"));!os.IsNotExist(err){writeJSON(w,409,map[string]any{"error":"Сначала останови наблюдение"});return}
  if err:=os.Remove(filepath.Join(d.base,"knd-incident.tar.gz"));err!=nil{writeJSON(w,409,map[string]any{"error":"Не удалось удалить архив"});return}
  for _,name:=range []string{"last-incidents.txt","last-storage.txt","last-result.txt"}{
   if err:=os.Remove(filepath.Join(d.base,name));err!=nil&&!os.IsNotExist(err){writeJSON(w,200,map[string]any{"output":"Архив удалён. Сводка будет очищена при следующем запуске."});return}
  }
  writeJSON(w,200,map[string]any{"output":"Архив удалён. Можно начать новую запись."});return
 }
 args,_:=arguments(a)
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
  sc:=bufio.NewScanner(io.LimitReader(f,4<<20));sc.Buffer(make([]byte,4096),1<<20)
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
 // Large archives need more than the standard 120-second response deadline.
 _=http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30*time.Minute))
 w.Header().Set("Content-Disposition",`attachment; filename="knd-incident.tar.gz"`)
 w.Header().Set("Content-Type","application/gzip")
 http.ServeContent(w,r,"knd-incident.tar.gz",st.ModTime(),f)
}
func (d *dashboard) handler() http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("/api/status",d.status);mux.HandleFunc("/api/action",d.act)
 mux.HandleFunc("/api/connections",d.connections);mux.HandleFunc("/api/devices",d.devices);mux.HandleFunc("/api/interfaces",d.interfaces);mux.HandleFunc("/archive",d.archive)
 sub,_:=fs.Sub(content,"static")
 mux.Handle("/",http.FileServer(http.FS(sub)))
 return d.secure(mux)
}
func main(){
 const base="/opt/knd"
 if len(os.Args)>1&&os.Args[1]=="setup-lan"{
  if err:=setupLAN(base,os.Args[2:]);err!=nil{log.Fatal(err)};return
 }
 if len(os.Args)>1&&os.Args[1]=="serve-lan"{
  if err:=serveLAN(base);err!=nil{log.Fatal(err)};return
 }
 if len(os.Args)>1&&os.Args[1]=="set-password"{
  p,e:=readPassword(os.Stdin);if e!=nil{log.Fatal(e)}
  if e=storePassword(base,p,true);e!=nil{log.Fatal(e)}
  fmt.Println("Password updated.");return
 }
 flagSet:=flag.NewFlagSet("serve",flag.ExitOnError)
 address:=flagSet.String("listen","127.0.0.1:8088","loopback only")
 args:=os.Args[1:];if len(args)>0&&args[0]=="serve"{args=args[1:]}
 _=flagSet.Parse(args)
 ip,_,err:=net.SplitHostPort(*address)
 if err!=nil||ip!="127.0.0.1"{log.Fatal("only 127.0.0.1 is allowed; use SSH forwarding")}
 verifier,e:=loadPassword(base);if e!=nil{log.Fatal(e)}
 d:=&dashboard{base:base,cli:"/opt/bin/kndctl",verifier:verifier,host:*address}
 srv:=&http.Server{Addr:*address,Handler:d.handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:12*time.Second,WriteTimeout:120*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192}
 log.Print("KND listening on loopback; SSH tunnel required")
 log.Fatal(srv.ListenAndServe())
}
