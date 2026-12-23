import os
def ping(host):
    os.system("ping -c1 " + host)   # command injection
