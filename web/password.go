package main

import (
 "bufio"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/subtle"
 "encoding/hex"
 "encoding/json"
 "errors"
 "hash"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"
 "unicode"
 "unicode/utf8"
)

const passwordRounds=600000
type passwordRecord struct{ Salt, Hash string; Rounds int }

// PBKDF2-HMAC-SHA256, one 32-byte output block. Match RFC 8018 test vectors.
func derivePassword(password,salt []byte, rounds int)[]byte{
 var mac hash.Hash=hmac.New(sha256.New,password)
 mac.Write(salt);mac.Write([]byte{0,0,0,1})
 u:=mac.Sum(nil);out:=append([]byte(nil),u...)
 for i:=1;i<rounds;i++{
  mac.Reset();mac.Write(u);u=mac.Sum(u[:0])
  for j:=range out{out[j]^=u[j]}
 }
 return out
}
func readPassword(in io.Reader)(string,error){
 r:=bufio.NewReader(io.LimitReader(in,1024))
 p,e:=r.ReadString('\n');if e!=nil{return "",errors.New("password input incomplete")}
 p=strings.TrimSuffix(p,"\n")
 if !utf8.ValidString(p)||utf8.RuneCountInString(p)<12||len(p)>256{return "",errors.New("password must be 12 or more characters, at most 256 bytes")}
 for _,c:=range p{if unicode.IsControl(c){return "",errors.New("password contains control characters")}}
 return p,nil
}
func storePassword(base,password string,replace bool)error{
 salt:=make([]byte,16);if _,e:=rand.Read(salt);e!=nil{return e}
 record:=passwordRecord{hex.EncodeToString(salt),hex.EncodeToString(derivePassword([]byte(password),salt,passwordRounds)),passwordRounds}
 data,e:=json.Marshal(record);if e!=nil{return e}
 path:=filepath.Join(base,"password.json")
 if !replace{return createExclusive(path,data,0600)}
 f,e:=os.CreateTemp(base,".password-");if e!=nil{return e};defer os.Remove(f.Name())
 if _,e=f.Write(data);e!=nil{f.Close();return e};if e=f.Close();e!=nil{return e}
 return os.Rename(f.Name(),path)
}
type passwordVerifier struct{
 salt,digest,cacheSalt []byte
 mu sync.Mutex
 cached [32]byte
 hasCache bool
 nextAttempt time.Time
}
func loadPassword(base string)(*passwordVerifier,error){
 path:=filepath.Join(base,"password.json")
 st,e:=os.Lstat(path);if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0{return nil,errors.New("private password record unavailable")}
 b,e:=os.ReadFile(path);if e!=nil{return nil,e}
 var r passwordRecord;if e=json.Unmarshal(b,&r);e!=nil{return nil,e}
 salt,e:=hex.DecodeString(r.Salt);if e!=nil||len(salt)!=16{return nil,errors.New("invalid password salt")}
 digest,e:=hex.DecodeString(r.Hash);if e!=nil||len(digest)!=32||r.Rounds!=passwordRounds{return nil,errors.New("invalid password record")}
 cacheSalt:=make([]byte,32);if _,e=rand.Read(cacheSalt);e!=nil{return nil,e}
 return &passwordVerifier{salt:salt,digest:digest,cacheSalt:cacheSalt},nil
}
func (v *passwordVerifier) verify(p string)bool{
 if len(p)>256||len(p)<12{return false}
 // A process-local keyed cache avoids repeated expensive hashing during polling.
 h:=hmac.New(sha256.New,v.cacheSalt);h.Write([]byte(p));fast:=h.Sum(nil)
 v.mu.Lock();defer v.mu.Unlock()
 if v.hasCache&&subtle.ConstantTimeCompare(fast,v.cached[:])==1{return true}
 if time.Now().Before(v.nextAttempt){return false}
 derived:=derivePassword([]byte(p),v.salt,passwordRounds)
 if subtle.ConstantTimeCompare(derived,v.digest)!=1{v.nextAttempt=time.Now().Add(2*time.Second);return false}
 copy(v.cached[:],fast);v.hasCache=true;return true
}
