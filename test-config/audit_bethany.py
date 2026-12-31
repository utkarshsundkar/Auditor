import re
import json

with open('BETHANY-60F_7-4_2795_202610051327.conf', 'r', encoding='utf-8', errors='ignore') as f:
    text = f.read()

def get_block(name):
    pattern = rf'^config {name}\s*\n(.*?)^end'
    m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
    return m.group(1) if m else ''

print("==================== VIP MAPPINGS ====================")
vip_blk = get_block('firewall vip')
vips = re.findall(r'edit "([^"]+)"\s*\n(.*?)\s*next', vip_blk, re.DOTALL)
for name, body in vips:
    extip = re.search(r'set extip (.*)', body)
    mappedip = re.search(r'set mappedip "([^"]+)"', body)
    extintf = re.search(r'set extintf (.*)', body)
    portfwd = re.search(r'set portforward (.*)', body)
    extport = re.search(r'set extport (.*)', body)
    mappedport = re.search(r'set mappedport (.*)', body)
    protocol = re.search(r'set protocol (.*)', body)
    print(f"VIP Name: {name}")
    print(f"  External IP: {extip.group(1) if extip else 'None'} | Interface: {extintf.group(1) if extintf else 'any'}")
    print(f"  Mapped Internal IP: {mappedip.group(1) if mappedip else 'None'}")
    print(f"  PortForward: {portfwd.group(1) if portfwd else 'disable'} | Proto: {protocol.group(1) if protocol else 'tcp'} | Port: {extport.group(1) if extport else 'ALL'} -> {mappedport.group(1) if mappedport else 'ALL'}\n")

print("==================== ALL FIREWALL POLICIES ====================")
policy_blk = get_block('firewall policy')
policies = re.findall(r'edit (\d+)\s*\n(.*?)\s*next', policy_blk, re.DOTALL)
for pid, body in policies:
    name = re.search(r'set name "([^"]+)"', body)
    srcintf = re.search(r'set srcintf (.*)', body)
    dstintf = re.search(r'set dstintf (.*)', body)
    srcaddr = re.search(r'set srcaddr (.*)', body)
    dstaddr = re.search(r'set dstaddr (.*)', body)
    action = re.search(r'set action (.*)', body)
    status = re.search(r'set status (.*)', body)
    service = re.search(r'set service (.*)', body)
    logtraffic = re.search(r'set logtraffic (.*)', body)
    utm_status = re.search(r'set utm-status (.*)', body)
    av = re.search(r'set av-profile (.*)', body)
    webfilter = re.search(r'set webfilter-profile (.*)', body)
    ips = re.search(r'set ips-sensor (.*)', body)
    app_ctrl = re.search(r'set application-list (.*)', body)
    ssl_ssh = re.search(r'set ssl-ssh-profile (.*)', body)
    nat = re.search(r'set nat (.*)', body)

    print(f"Policy ID: {pid} | Name: {name.group(1) if name else 'None'} | Status: {status.group(1) if status else 'enable'} | Action: {action.group(1) if action else 'accept'}")
    print(f"  From: {srcintf.group(1) if srcintf else ''} ({srcaddr.group(1) if srcaddr else ''}) -> To: {dstintf.group(1) if dstintf else ''} ({dstaddr.group(1) if dstaddr else ''})")
    print(f"  Service: {service.group(1) if service else 'ALL'} | NAT: {nat.group(1) if nat else 'disable'} | Log: {logtraffic.group(1) if logtraffic else 'disable'}")
    print(f"  UTM: {utm_status.group(1) if utm_status else 'disable'} | AV: {av.group(1) if av else 'None'} | IPS: {ips.group(1) if ips else 'None'} | WebFilter: {webfilter.group(1) if webfilter else 'None'} | AppControl: {app_ctrl.group(1) if app_ctrl else 'None'} | SSL: {ssl_ssh.group(1) if ssl_ssh else 'None'}\n")

print("==================== IPS SENSORS ====================")
print(get_block('ips sensor'))

print("==================== AV PROFILES ====================")
print(get_block('antivirus profile'))

print("==================== WEBFILTER PROFILES ====================")
print(get_block('webfilter profile'))

print("==================== USER AUTH & PASSWORDS ====================")
print("User password policy:")
print(get_block('user password-policy'))
print("System password policy:")
print(get_block('system password-policy'))

