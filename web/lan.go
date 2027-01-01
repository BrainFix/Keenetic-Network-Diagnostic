package main

import (
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "errors"
 "flag"
 "fmt"
 "log"
 "io"
 "math/big"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 "time"
)

type lanConfig struct { Interface, IP, CIDR, Port string }

// Select one RFC1918 IPv4 on the named interface. Fail closed if ambiguous.
func lanAddress(iface, preferred string)(net.IP,*net.IPNet,error){
 if !validInterface(iface){return nil,nil,errors.New("invalid LAN interface")}
 i,err:=net.InterfaceByName(iface);if err!=nil{return nil,nil,err}
 if i.Flags&net.FlagUp==0||i.Flags&net.FlagLoopback!=0{return nil,nil,errors.New("LAN interface is not up")}
 addrs,err:=i.Addrs();if err!=nil{return nil,nil,err}
 var ip net.IP;var network *net.IPNet
 for _,a:=range addrs {
  p,n,e:=net.ParseCIDR(a.String());if e!=nil||p.To4()==nil||!p.IsPrivate(){continue}
  if preferred!=""&&p.String()!=preferred{continue}
  if ip!=nil{return nil,nil,errors.New("multiple LAN IPv4 addresses; specify -ip")}
  ip=p.To4();network=n
 }
 if ip==nil{return nil,nil,errors.New("no private IPv4 on LAN interface")}
 return ip,network,nil
}
func createExclusive(path string,b []byte,mode os.FileMode)error{
 f,e:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,mode);if e!=nil{return e}
 _,e=f.Write(b);ce:=f.Close();if e!=nil{return e};return ce
}
func newCertificate(ip net.IP)([]byte,[]byte,[32]byte,error){
 var zero [32]byte
 key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{return nil,nil,zero,e}
 serial,e:=rand.Int(rand.Reader,new(big.Int).Lsh(big.NewInt(1),128));if e!=nil{return nil,nil,zero,e}
 now:=time.Now()
 cert:=x509.Certificate{SerialNumber:serial,NotBefore:now.Add(-24*time.Hour),NotAfter:now.AddDate(2,0,0),IPAddresses:[]net.IP{ip},KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},BasicConstraintsValid:true}
 der,e:=x509.CreateCertificate(rand.Reader,&cert,&cert,&key.PublicKey,key);if e!=nil{return nil,nil,zero,e}
 priv,e:=x509.MarshalPKCS8PrivateKey(key);if e!=nil{return nil,nil,zero,e}
 return pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:priv}),sha256.Sum256(der),nil
}
func setupLAN(base string,args []string)error{
 f:=flag.NewFlagSet("setup-lan",flag.ContinueOnError)
 iface:=f.String("interface","br0","LAN network interface")
 preferred:=f.String("ip","","optional specific LAN address")
 if e:=f.Parse(args);e!=nil{return e};if f.NArg()!=0{return errors.New("unexpected setup arguments")}
 ip,network,e:=lanAddress(*iface,*preferred);if e!=nil{return e}
 cfg:=lanConfig{*iface,ip.String(),network.String(),"8088"}
 cert,key,fp,e:=newCertificate(ip);if e!=nil{return e}
 b,e:=json.Marshal(cfg);if e!=nil{return e}
 for _,file:=range []struct{name string;content []byte}{{"lan.json",b},{"lan-cert.pem",cert},{"lan-key.pem",key}}{
  if e=createExclusive(filepath.Join(base,file.name),file.content,0600);e!=nil{return e}
 }
 if e=createToken(filepath.Join(base,"web-token"));e!=nil{return e}
 fmt.Printf("URL: https://%s\nUsername: knd\nCertificate SHA256: %X\n",net.JoinHostPort(cfg.IP,cfg.Port),fp)
 return nil
}
func serveLAN(base string)error{
 b,e:=os.ReadFile(filepath.Join(base,"lan.json"));if e!=nil{return e}
 var c lanConfig;if e=json.Unmarshal(b,&c);e!=nil{return e}
 ip,n,e:=lanAddress(c.Interface,c.IP);if e!=nil{return e}
 if ip.String()!=c.IP||n.String()!=c.CIDR||c.Port!="8088"{return errors.New("LAN address/configuration changed; refuse to listen")}
 token,e:=os.ReadFile(filepath.Join(base,"web-token"));if e!=nil{return e}
 secret:=strings.TrimSpace(string(token));if len(secret)!=48{return errors.New("invalid password")}
 pair,e:=tls.LoadX509KeyPair(filepath.Join(base,"lan-cert.pem"),filepath.Join(base,"lan-key.pem"));if e!=nil{return e}
 parsed,e:=x509.ParseCertificate(pair.Certificate[0]);if e!=nil{return e}
 if e=parsed.VerifyHostname(c.IP);e!=nil{return e}
 if time.Now().After(parsed.NotAfter)||time.Now().Before(parsed.NotBefore){return errors.New("certificate expired or router clock invalid")}
 host:=net.JoinHostPort(c.IP,c.Port)
 // Linux socket-level interface binding plus source subnet, Host and TLS checks.
 // Never silently fall back if the kernel rejects SO_BINDTODEVICE.
 lc:=net.ListenConfig{Control:func(network,address string,raw syscall.RawConn)error{
  var sockErr error
  if e:=raw.Control(func(fd uintptr){sockErr=syscall.SetsockoptString(int(fd),syscall.SOL_SOCKET,syscall.SO_BINDTODEVICE,c.Interface)});e!=nil{return e};return sockErr
 }}
 listener,e:=lc.Listen(context.Background(),"tcp4",host);if e!=nil{return e};defer listener.Close()
 d:=&dashboard{base:base,cli:"/opt/bin/kndctl",secret:secret,host:host,lan:n}
 srv:=&http.Server{Addr:host,Handler:d.handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:12*time.Second,WriteTimeout:120*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192,ErrorLog:log.New(io.Discard,"",0),TLSConfig:&tls.Config{MinVersion:tls.VersionTLS12,Certificates:[]tls.Certificate{pair}}}
 ready:=filepath.Join(base,"web.ready")
 if e=os.WriteFile(ready,[]byte(fmt.Sprint(os.Getpid())),0600);e!=nil{return e}
 defer os.Remove(ready)
 log.Printf("KND LAN HTTPS: https://%s on %s",host,c.Interface)
 return srv.ServeTLS(listener,"","")
}
