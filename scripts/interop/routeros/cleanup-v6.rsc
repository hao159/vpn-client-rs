# Removes every object v6-lab.rsc created, and nothing else. cleanup.rsc uses menus that
# RouterOS 6 does not have.
:local tag "^vpnrs:"
/interface sstp-server server set enabled=no certificate=none authentication=pap,chap,mschap1,mschap2 default-profile=default tls-version=any pfs=no force-aes=no
# *0 is the factory value; this menu does not take "none".
/interface ovpn-server server set enabled=no certificate=*0 auth=sha1,md5 cipher=blowfish128,aes128 default-profile=default
/interface l2tp-server server set enabled=no authentication=pap,chap,mschap1,mschap2 default-profile=default-encryption
/ip firewall filter remove [find comment~$tag]
/radius remove [find comment~$tag]
/ip ipsec identity remove [find comment~$tag]
/ip ipsec policy remove [find comment~$tag]
/ip ipsec peer remove [find comment~$tag]
/ip ipsec mode-config remove [find name~"^vpnrs-"]
/ip ipsec policy group remove [find name~"^vpnrs-"]
/ip ipsec profile remove [find name~"^vpnrs-"]
/ip ipsec proposal remove [find name~"^vpnrs-"]
/ppp secret remove [find comment~$tag]
/ppp profile remove [find comment~$tag]
/interface list remove [find comment~$tag]
/ip pool remove [find name~"^vpnrs-"]
/certificate remove [find name~"^vpnrs-"]
