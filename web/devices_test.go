package main

import ("net";"testing")

func TestDeviceDiscovery(t *testing.T){
 text:=[]byte(`host:
    mac: 02:00:00:00:00:01
    ip: 192.168.1.20
    hostname: test-host
    name: My test device
    interface:
        id: Bridge0
        name: Home
    active: yes
host:
    mac: 02:00:00:00:00:02
    ip: 192.168.1.21
    hostname: other-host
    name:
    interface:
        id: Bridge0
        name: Home
host:
    mac: 02:00:00:00:00:03
    ip: 192.168.2.22
    name: Guest
    interface:
        name: Guest network
host:
    ip: 198.51.100.2
    name: External
`)
 named:=parseHotspot(text)
 if len(named)!=3||named[0].Name!="My test device"||named[1].Name!="other-host"{t.Fatalf("bad CLI parse: %#v",named)}
 arp:=parseARP([]byte("IP address HW type Flags HW address Mask Device\n192.168.1.20 0x1 0x2 02:00:00:00:00:01 * br0\n192.168.1.22 0x1 0x2 02:00:00:00:00:04 * br0\n192.168.1.23 0x1 0x0 00:00:00:00:00:00 * br0\n"))
 _,lan,_:=net.ParseCIDR("192.168.1.0/24")
 ds:=mergeDevices(named,arp,[]*net.IPNet{lan},map[string]bool{"192.168.1.21":true})
 if len(ds)!=2||ds[0].IP!="192.168.1.20"||ds[0].Name!="My test device"||ds[1].IP!="192.168.1.22"{t.Fatalf("bad merge: %#v",ds)}
 j:=parseHotspot([]byte(`{"host":[{"ip":"192.168.1.20","name":"JSON client"}]}`))
 if len(j)!=1||j[0].Name!="JSON client"{t.Fatalf("bad JSON parse: %#v",j)}
}
func TestAutomaticArguments(t *testing.T){
 args,e:=arguments(action{Action:"start",Scope:"all",Depth:5})
 if e!=nil||len(args)!=7||args[4]!="auto"||args[5]!="auto"||args[6]!="512"{t.Fatalf("%v %v",args,e)}
 if _,e=arguments(action{Action:"restart"});e==nil{t.Fatal("obsolete restart accepted")}
 if _,e=arguments(action{Action:"recovered"});e==nil{t.Fatal("obsolete recovered accepted")}
}
