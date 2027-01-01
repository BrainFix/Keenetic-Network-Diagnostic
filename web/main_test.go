package main
import("testing";"net/http";"net/http/httptest";"strings";"os";"path/filepath")
func TestArguments(t *testing.T){
 for _,a:=range []action{{Action:"start",Scope:"all",Depth:5,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"192.0.2.10",PCAP:true,Depth:10,LAN:"br0",WAN:"eth3"},{Action:"mark"}}{if _,e:=arguments(a);e!=nil{t.Fatal(e)}}
 for _,a:=range []action{{Action:"start",Scope:";rm -rf /",Depth:5,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"all",Depth:7,LAN:"br0",WAN:"eth3"},{Action:"start",Scope:"all",Depth:5,LAN:"br0",WAN:"eth3;id"},{Action:"uninstall"}}{if _,e:=arguments(a);e==nil{t.Fatalf("accepted %#v",a)}}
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
func TestToken(t *testing.T){p:=filepath.Join(t.TempDir(),"token");if e:=createToken(p);e!=nil{t.Fatal(e)};b,e:=os.ReadFile(p);if e!=nil||len(strings.TrimSpace(string(b)))!=48{t.Fatal("invalid token")};if e=createToken(p);e==nil{t.Fatal("overwritten token")}}
var _ = http.StatusOK
