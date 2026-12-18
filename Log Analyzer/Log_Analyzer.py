from itertools import count
import re
with open(r"C:\Users\goomb\OneDrive\Desktop\claude\projects\Log Analyzer\Log Analyzer\OpenSSHLog\OpenSSH_2k.log", encoding="utf-8") as f :
    ips = {}
    for line in f :
        sus = "POSSIBLE BREAK-IN ATTEMPT!" in line     
        match = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        if match :
            if match.group() in ips:
                ips[match.group()]["count"] += 1
            else :
                ips[match.group()] = {"count" : 1, "status" : "normal"}
            if sus :
                ips[match.group()]["status"] = "sus"

            
for ip, data in ips.items():
    print(ip, data["count"], data["status"])