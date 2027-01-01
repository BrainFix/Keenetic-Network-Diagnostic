package main

import (
 "crypto/tls"
 "crypto/x509"
 "encoding/pem"
 "net"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestLANAccess(t *testing.T){
 _,network,_:=net.ParseCIDR("192.168.3.0/24")
 d:=&dashboard{base:t.TempDir(),cli:"/nonexistent",host:"192.168.3.1:8088",secret:"secret",lan:network}
 for _,c:=range []struct{peer,host,method,origin,auth,header string;encrypted bool;want int}{
 {"192.168.3.9:1234",d.host,"GET","","secret","",true,200},
 {"192.168.3.9:1234",d.host,"GET","","secret","",false,403},
 {"192.168.4.9:1234",d.host,"GET","","secret","",true,403},
 {"127.0.0.1:1234",d.host,"GET","","secret","",true,403},
 {"192.168.3.9:1234","evil.example","GET","","secret","",true,403},
 {"192.168.3.9:1234",d.host,"GET","","","",true,401},
 {"192.168.3.9:1234",d.host,"POST","http://"+d.host,"secret","1",true,403},
 {"192.168.3.9:1234",d.host,"POST","https://evil.example","secret","1",true,403},
 {"192.168.3.9:1234",d.host,"POST","https://"+d.host,"secret","",true,403},
 {"192.168.3.9:1234",d.host,"POST","https://"+d.host,"secret","1",true,400},
 }{
  path:="/";scheme:="http";if c.encrypted{scheme="https"};if c.method=="POST"{path="/api/action"}
  r:=httptest.NewRequest(c.method,scheme+"://"+c.host+path,strings.NewReader(`{"action":"exec"}`))
  r.RemoteAddr=c.peer;r.Header.Set("Origin",c.origin);r.Header.Set("X-KND-Action",c.header);r.Header.Set("Content-Type","application/json")
  if c.auth!=""{r.SetBasicAuth("knd",c.auth)}
  w:=httptest.NewRecorder();d.handler().ServeHTTP(w,r);if w.Code!=c.want{t.Errorf("%+v => %d",c,w.Code)}
 }
}
func TestCertificate(t *testing.T){
 cert,key,_,err:=newCertificate(net.ParseIP("192.168.3.1"));if err!=nil{t.Fatal(err)}
 if _,err=tls.X509KeyPair(cert,key);err!=nil{t.Fatal(err)}
 block,_:=pem.Decode(cert);c,err:=x509.ParseCertificate(block.Bytes);if err!=nil{t.Fatal(err)}
 if err=c.VerifyHostname("192.168.3.1");err!=nil{t.Fatal(err)}
 if err=c.VerifyHostname("192.168.3.2");err==nil{t.Fatal("certificate accepts wrong IP")}
}
func TestDeleteArchive(t *testing.T){
 d:=&dashboard{base:t.TempDir(),host:"127.0.0.1:8088",secret:"secret"}
 archive:=filepath.Join(d.base,"knd-incident.tar.gz");active:=filepath.Join(d.base,"active")
 if err:=os.WriteFile(archive,[]byte("archive"),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(active,nil,0600);err!=nil{t.Fatal(err)}
 send:=func()int{r:=httptest.NewRequest("POST","http://"+d.host+"/api/action",strings.NewReader(`{"action":"delete-archive"}`));r.RemoteAddr="127.0.0.1:1000";r.SetBasicAuth("knd","secret");r.Header.Set("Origin","http://"+d.host);r.Header.Set("X-KND-Action","1");r.Header.Set("Content-Type","application/json");w:=httptest.NewRecorder();d.handler().ServeHTTP(w,r);return w.Code}
 if send()!=409{t.Fatal("deleted active archive")}
 if err:=os.Remove(active);err!=nil{t.Fatal(err)}
 if send()!=200{t.Fatal("delete failed")}
 if _,err:=os.Stat(archive);!os.IsNotExist(err){t.Fatal("archive still exists")}
}
