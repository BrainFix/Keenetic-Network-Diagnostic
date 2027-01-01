package main
import("encoding/hex";"os";"path/filepath";"strings";"testing";"time")
func TestPBKDF2Vector(t *testing.T){
 if got:=hex.EncodeToString(derivePassword([]byte("password"),[]byte("salt"),2));got!="ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"{t.Fatal(got)}
}
func TestPassword(t *testing.T){
 p:="arbitrary local passphrase"
 base:=t.TempDir()
 if _,e:=readPassword(strings.NewReader("short\n"));e==nil{t.Fatal("short accepted")}
 v,e:=readPassword(strings.NewReader(p+"\n"));if e!=nil||v!=p{t.Fatal(e)}
 if e=storePassword(base,p,false);e!=nil{t.Fatal(e)}
 b,e:=os.ReadFile(filepath.Join(base,"password.json"));if e!=nil||strings.Contains(string(b),p){t.Fatal("plaintext password stored")}
 a,e:=loadPassword(base);if e!=nil{t.Fatal(e)}
 if !a.verify(p)||!a.verify(p){t.Fatal("password rejected")}
 if a.verify("incorrect long password"){t.Fatal("incorrect accepted")}
 if !a.verify(p){t.Fatal("cached correct password failed")}
 if e=storePassword(base,"new personal password",true);e!=nil{t.Fatal(e)}
 a,e=loadPassword(base);if e!=nil||!a.verify("new personal password"){t.Fatal("new password rejected")}
 a.nextAttempt=time.Time{}
 if a.verify(p){t.Fatal("old password accepted")}
}
