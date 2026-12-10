# jul/02/2024 18:14:24 by RouterOS 6.49.18
# software id = TQVT-Y8CA
#
# model = RouterBOARD 941-2nD
# serial number = 8AFE08F7E2AD
/interface pwr-line
set [ find default-name=pwr-line1 ] disabled=yes name=ether5
/interface bridge
add name=bridge1
/interface ethernet
set [ find default-name=ether1 ] comment="Ether1 tidak boleh di disable dan ti\
    dak boleh ditambahkan ip address baru. Konfigurasi IP untuk Ether1 dibiark\
    an apa adanya" name=ether1-isp2
/interface wireless
set [ find default-name=wlan1 ] band=2ghz-b/g/n frequency=2442 ssid=kalapa \
    wireless-protocol=nv2
/interface wireless security-profiles
set [ find default=yes ] supplicant-identity=MikroTik
/routing bgp instance
add as=202 name=bgp1 router-id=2.2.2.2
/interface bridge port
add bridge=bridge1 interface=ether3
add bridge=bridge1 interface=ether4
/ip address
add address=192.168.10.22/24 comment="Jangan diremove/disable yaa, dan jangan \
    di tamahkan IP address baru di Ether1" interface=ether1-isp2 network=\
    192.168.10.0
add address=192.168.50.1/24 interface=bridge1 network=192.168.50.0
/ip dhcp-client
add interface=ether1-isp2
/ip dhcp-relay
add dhcp-server=10.2.0.6 disabled=no interface=ether4 local-address=\
    10.111.2.1 name=relay1
/ip dhcp-server network
add address=192.168.20.0/24 dns-server=1.1.1.1 gateway=192.168.20.1
/ip firewall filter
add action=accept chain=input dst-port=22 protocol=tcp src-address-list=\
    portguard-authorized
add action=drop chain=input dst-port=22 protocol=tcp
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1-isp2
add action=accept chain=srcnat out-interface=ether1-isp2
/ip route
add distance=1 gateway=192.168.10.1
/ip service
set api address=192.168.50.0/24
/ipv6 address
# address pool error: pool not found: 2.2 (4)
add address=::/127 advertise=no from-pool=2.2 interface=ether1-isp2
/ipv6 dhcp-client
add add-default-route=yes interface=ether1-isp2 pool-name=2.2 \
    pool-prefix-length=127 request=prefix
/mpls interface
add interface=ether3
add interface=ether4
/mpls ldp
set enabled=yes
/mpls ldp interface
add interface=ether3
add interface=ether4
/routing bgp network
add network=2.2.1.0/30
add network=2.3.2.0/30
/routing bgp peer
add instance=bgp1 name=RM-1 remote-address=2.2.1.2 remote-as=101
add instance=bgp1 name=RM-3 remote-address=2.3.2.2 remote-as=303
/system clock
set time-zone-name=Asia/Jakarta
/system identity
set name="Blok 2.2"
