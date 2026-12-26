# Removes every object the lab scripts created ("vpnrs:" comments, "vpnrs-" names).
# Safe on either router and when nothing is left; it touches nothing else.
:local tag "^vpnrs:"
/ip firewall filter remove [find comment~$tag]
/ip firewall nat remove [find comment~$tag]
/ip ipsec identity remove [find comment~$tag]
/ip ipsec policy remove [find comment~$tag]
/ip ipsec peer remove [find comment~$tag]
/ip ipsec mode-config remove [find name~"^vpnrs-"]
/ip ipsec policy group remove [find name~"^vpnrs-"]
/ip ipsec profile remove [find name~"^vpnrs-"]
/ip ipsec proposal remove [find name~"^vpnrs-"]
/interface ovpn-server server remove [find comment~$tag]
/interface sstp-server server set enabled=no port=443 certificate=none authentication=pap,chap,mschap1,mschap2 default-profile=default
/interface l2tp-server server set enabled=no use-ipsec=no authentication=pap,chap,mschap1,mschap2 default-profile=default-encryption
/ppp secret remove [find comment~$tag]
/ppp profile remove [find comment~$tag]
/radius remove [find comment~$tag]
/interface wireguard peers remove [find comment~$tag]
/ip address remove [find comment~$tag]
/interface list member remove [find comment~$tag]
/interface wireguard remove [find comment~$tag]
/interface list remove [find comment~$tag]
/ip pool remove [find comment~$tag]
/certificate remove [find name~"^vpnrs-"]
/system logging remove [find comment~$tag]
