# jul/02/2024 16:45:41 by RouterOS 6.49.18
# software id = AWYR-HEP2
#
# model = RouterBOARD 941-2nD
# serial number = 8AFE0880D7E9
/interface ethernet
set [ find default-name=ether1 ] comment="Ethe1 tidak boleh di disable dan IP \
    address tidak boleh diganti, apalagi ditambah."
/interface wireless
set [ find default-name=wlan1 ] band=2ghz-b/g/n country=no_country_set \
    disabled=no frequency=2442 frequency-mode=manual-txpower mode=ap-bridge \
    ssid=skp wireless-protocol=802.11
/interface wireless nstreme
set wlan1 enable-nstreme=yes
/interface wireless security-profiles
set [ find default=yes ] supplicant-identity=MikroTik
add authentication-types=wpa2-psk mode=dynamic-keys name=kel-2 \
    supplicant-identity="" wpa2-pre-shared-key=SBY1234567
/ip address
add address=192.168.10.23/24 interface=ether1 network=192.168.10.0
add address=192.168.50.2/24 interface=ether3 network=192.168.50.0
/ip dhcp-client
add interface=ether1
add add-default-route=no
/ip dhcp-relay
add dhcp-server=192.168.2.1 disabled=no interface=ether2 local-address=\
    192.168.3.1 name=relay1
/ip dhcp-server network
add address=192.168.4.0/24 gateway=192.168.4.100
add address=192.168.30.0/24 dns-server=1.1.1.1 gateway=192.168.30.1
add address=192.168.100.0/24 dns-server=1.1.1.1 gateway=192.168.100.1
/ip firewall filter
add action=accept chain=input dst-port=22 protocol=tcp src-address-list=\
    portguard-authorized
add action=drop chain=input dst-port=22 protocol=tcp
/ip firewall nat
add action=masquerade chain=srcnat
/ip route
add distance=1 gateway=192.168.10.1
/ipv6 address
# address pool error: pool not found: 2.3 (4)
add address=::/127 advertise=no from-pool=2.3 interface=ether1
/ipv6 dhcp-client
add add-default-route=yes interface=ether1 pool-name=2.3 pool-prefix-length=\
    127 request=prefix
/routing rip interface
add interface=ether2 receive=v2
/routing rip network
add network=172.24.1.0/30
/system clock
set time-zone-name=Asia/Jakarta
/system identity
set name="Blok 2.3"
/system note
set note="KELOMPOK KEVIN JARNIR" show-at-login=no
