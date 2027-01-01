package main

import (
 "bufio"
 "context"
 "encoding/json"
 "io"
 "net"
 "net/http"
 "os"
 "os/exec"
 "sort"
 "strconv"
 "strings"
 "time"
 "unicode"
)

type device struct {IP string `json:"ip"`; Name string `json:"name,omitempty"`; MAC string `json:"mac,omitempty"`}

func cleanName(v string)string{
 v=strings.Trim(strings.TrimSpace(v),"\"")
 var b strings.Builder
 for _,c:=range v{if !unicode.IsControl(c)&&b.Len()<128{b.WriteRune(c)}}
 return strings.TrimSpace(b.String())
}
func validDevice(d device)bool{
 p:=net.ParseIP(d.IP)
 return p!=nil&&p.To4()!=nil&&p.IsPrivate()&&!p.IsLoopback()
}
// Keenetic CLI show ip hotspot: named devices, with DHCP hostname as fallback.
// Parse both the documented text blocks and JSON host arrays if returned.
func parseHotspot(data []byte)[]device{
 type entry struct{IP,Name,Hostname,MAC string}
 var js struct{Host []entry `json:"host"`}
 if json.Unmarshal(data,&js)==nil&&len(js.Host)>0{
  var ds []device
  for _,e:=range js.Host{n:=e.Name;if n==""{n=e.Hostname};d:=device{e.IP,cleanName(n),e.MAC};if validDevice(d){ds=append(ds,d)}}
  return ds
 }
 var ds []device;var d device;var hostname string;inside:=false
 flush:=func(){if d.Name==""{d.Name=hostname};if inside&&validDevice(d){ds=append(ds,d)};d=device{};hostname=""}
 sc:=bufio.NewScanner(strings.NewReader(string(data)))
 for sc.Scan(){
  line:=strings.TrimSpace(sc.Text())
  if line=="host:"{flush();inside=true;continue}
  if !inside{continue}
  k,v,ok:=strings.Cut(line,":");if !ok{continue}
  v=cleanName(v)
  switch k{case "ip":if d.IP==""{d.IP=v};case "mac":if d.MAC==""{d.MAC=v};case "hostname":if hostname==""{hostname=v};case "name":if d.Name==""{d.Name=v};case "interface":inside=true}
  // The interface block also contains "name:" (e.g. Home), never use it as host name.
  if k=="interface"{if d.Name==""{d.Name=hostname};flush();inside=false}
 }
 flush()
 return ds
}
func parseARP(data []byte)[]device{
 var out []device
 sc:=bufio.NewScanner(strings.NewReader(string(data)))
 for sc.Scan(){f:=strings.Fields(sc.Text());if len(f)<6{continue};flags,e:=strconv.ParseUint(f[2],0,32);if e!=nil||flags&2==0{continue}
  mac,e:=net.ParseMAC(f[3]);if e!=nil||mac.String()=="00:00:00:00:00:00"{continue}
  d:=device{IP:f[0],MAC:mac.String()};if validDevice(d){out=append(out,d)}
 }
 return out
}
func localNetworks(primary *net.IPNet)([]*net.IPNet,map[string]bool){
 nets:=[]*net.IPNet{};if primary!=nil{nets=append(nets,primary)}
 own:=map[string]bool{}
 interfaces,_:=net.Interfaces()
 for _,i:=range interfaces{
  addrs,_:=i.Addrs()
  for _,a:=range addrs{p,n,e:=net.ParseCIDR(a.String());if e!=nil||p.To4()==nil{continue}
   own[p.String()]=true
   if i.Flags&net.FlagUp!=0&&strings.HasPrefix(i.Name,"br")&&p.IsPrivate(){nets=append(nets,n)}
  }
 }
 return nets,own
}
func mergeDevices(named,arp []device,nets []*net.IPNet,own map[string]bool)[]device{
 byIP:=map[string]device{}
 // Prefer router names. Unnamed entries from ARP maintain coverage when CLI unavailable.
 for _,set:=range [][]device{named,arp}{for _,d:=range set{
  if !validDevice(d)||own[d.IP]{continue}
  ip:=net.ParseIP(d.IP);local:=false;for _,n:=range nets{if n.Contains(ip){local=true;break}}
  if !local{continue}
  if prev,ok:=byIP[d.IP];ok{if prev.Name==""{prev.Name=d.Name};if prev.MAC==""{prev.MAC=d.MAC};byIP[d.IP]=prev}else{byIP[d.IP]=d}
  if len(byIP)>=1024{break}
 }}
 ds:=make([]device,0,len(byIP));for _,d:=range byIP{ds=append(ds,d)}
 sort.Slice(ds,func(i,j int)bool{
  a,b:=ds[i],ds[j]
  if a.Name!=""&&b.Name==""{return true};if a.Name==""&&b.Name!=""{return false}
  if strings.ToLower(a.Name)!=strings.ToLower(b.Name){return strings.ToLower(a.Name)<strings.ToLower(b.Name)}
  return string(net.ParseIP(a.IP).To4())<string(net.ParseIP(b.IP).To4())
 })
 return ds
}
func hotspot(ctx context.Context)[]device{
 path:="/bin/ndmc"
 if _,e:=os.Stat(path);e!=nil{var err error;path,err=exec.LookPath("ndmc");if err!=nil{return nil}}
 ctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,path,"-c","show ip hotspot")
 cmd.Env=[]string{"PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin","LANG=C"}
 out,e:=cmd.StdoutPipe();if e!=nil{return nil};cmd.Stderr=io.Discard
 if e=cmd.Start();e!=nil{return nil}
 b,e:=io.ReadAll(io.LimitReader(out,(1<<20)+1))
 if len(b)>1<<20||e!=nil{cancel();cmd.Wait();return nil}
 if e=cmd.Wait();e!=nil{return nil}
 return parseHotspot(b)
}
func (d *dashboard) devices(w http.ResponseWriter,r *http.Request){
 if r.Method!="GET"{http.Error(w,"Method",405);return}
 names:=hotspot(r.Context())
 b,_:=os.ReadFile("/proc/net/arp")
 nets,own:=localNetworks(d.lan)
 ds:=mergeDevices(names,parseARP(b),nets,own)
 source:="ARP";if len(names)>0{source="Keenetic + ARP"}
 writeJSON(w,200,map[string]any{"devices":ds,"source":source})
}
func (d *dashboard) interfaces(w http.ResponseWriter,r *http.Request){
 if r.Method!="GET"{http.Error(w,"Method",405);return}
 scope:=r.URL.Query().Get("scope");if scope==""{scope="all"}
 if scope!="all"{p:=net.ParseIP(scope);if p==nil||p.To4()==nil||strings.Contains(scope,":"){writeJSON(w,400,map[string]any{"error":"Недопустимый IPv4"});return}}
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 out,e:=d.command(ctx,"interfaces",scope)
 if e!=nil{writeJSON(w,409,map[string]any{"error":out});return}
 v:=map[string]string{};for _,line:=range strings.Split(out,"\n"){k,x,ok:=strings.Cut(line,"=");if ok&&(k=="LAN"||k=="WAN")&&validInterface(x){v[k]=x}}
 if v["LAN"]==""||v["WAN"]==""||v["LAN"]==v["WAN"]{writeJSON(w,409,map[string]any{"error":"Интерфейсы не определены"});return}
 writeJSON(w,200,map[string]any{"lan":v["LAN"],"wan":v["WAN"]})
}
