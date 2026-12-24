# jan/15/2024 10:00:00 by RouterOS 7.12
/interface bridge
add name=br-lan comment="LAN bridge"
/interface vlan
add name=vlan-mgmt vlan-id=120 interface=br-lan
/ip address
add address=10.120.0.1/24 interface=br-lan
/ip route
add dst-address=0.0.0.0/0 gateway=10.120.0.254 distance=1
/system identity
set name=mtk-edge-01
/ip pool
add name=pool-office ranges=10.120.10.10-10.120.10.100
/ip dhcp-server
add name=dhcp-office interface=br-lan address-pool=pool-office disabled=no
/ip firewall address-list
add list=allow-mgmt address=10.120.0.50 comment="NetOps workstation"
/ip firewall filter
add chain=input action=accept src-address-list=allow-mgmt comment="Allow NetOps"
/ip firewall nat
add chain=srcnat out-interface=br-lan action=masquerade
/ppp secret
add name=vpn-user-finance password=FinancePskSecret123 service=pppoe
/user
add name=netadmin password=RouterAdminPass123 group=full comment="Primary admin"
/routing bgp connection
add name=bgp-isp remote.address=203.0.113.50 remote.as=64520 local.role=ebgp as=65060
/system ntp client
set enabled=yes servers=ntp.acme.com
/ip dns
set servers=10.120.0.53
/snmp
set contact="NetOps netops@acme.com" location="DC1 Rack5" community=mtk-ro
