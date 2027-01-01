package main
import("testing";"net/http";"net/http/httptest";"strings")
func TestArguments(t *testing.T){
 for _,a:=range []action{{Action:"start",Scope:"all",Depth:5,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"192.0.2.10",PCAP:true,Depth:10,LAN:"br0",WAN:"eth3"},{Action:"mark"}}{if _,e:=arguments(a);e!=nil{t.Fatal(e)}}
 for _,a:=range []action{{Action:"start",Scope:";rm -rf /",Depth:5,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"all",Depth:7,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"all",Depth:5,LAN:"br0",WAN:"eth3;id"},{Action:"uninstall"}}{if _,e:=arguments(a);e==nil{t.Fatalf("accepted %#v",a)}}
}
func TestRecordingBudget(t *testing.T){
 for _,c:=range []struct{budget int;want string}{{0,"512"},{256,"256"},{512,"512"},{1024,"1024"}}{
  args,e:=arguments(action{Action:"start",Scope:"all",Depth:5,Budget:c.budget});if e!=nil||len(args)!=7||args[6]!=c.want{t.Fatalf("%v %v",args,e)}
 }
 for _,b:=range []int{-1,90,2048}{if _,e:=arguments(action{Action:"start",Scope:"all",Depth:5,Budget:b});e==nil{t.Fatalf("accepted %d",b)}}
 args,e:=arguments(action{Action:"stop"});if e!=nil||len(args)!=2||args[1]!="--async"{t.Fatalf("%v %v",args,e)}
}
func TestSecurity(t *testing.T){
 d:=&dashboard{base:t.TempDir(),cli:"/nonexistent",host:"127.0.0.1:8088",secret:"secret"}
 for _,c:=range []struct{method,path,host,remote,origin,auth,header string;want int}{
 {"GET","/","127.0.0.1:8088","127.0.0.1:1234","","","",401},
 {"GET","/","127.0.0.1:8088","192.168.0.2:1234","","secret","",403},
 {"GET","/","evil.example","127.0.0.1:1234","","secret","",403},
 {"GET","/","127.0.0.1:8088","127.0.0.1:1234","","secret","",200},
 {"POST","/api/action","127.0.0.1:8088","127.0.0.1:1234","http://evil.example","secret","1",403},
 {"POST","/api/action","127.0.0.1:8088","127.0.0.1:1234","http://127.0.0.1:8088","secret","",403},
 {"POST","/api/action","127.0.0.1:8088","127.0.0.1:1234","http://127.0.0.1:8088","secret","1",400},
 }{r:=httptest.NewRequest(c.method,"http://"+c.host+c.path,strings.NewReader(`{"action":"exec"}`));r.RemoteAddr=c.remote;r.Header.Set("Origin",c.origin);r.Header.Set("X-KND-Action",c.header);r.Header.Set("Content-Type","application/json");if c.auth!=""{r.SetBasicAuth("knd",c.auth)};w:=httptest.NewRecorder();d.handler().ServeHTTP(w,r);if w.Code!=c.want{t.Errorf("%+v: got %d",c,w.Code)}}
}
var _ = http.StatusOK
