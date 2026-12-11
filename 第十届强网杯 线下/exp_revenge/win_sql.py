#!/usr/bin/env python3
# Windows client: connect to db as cloud@192.168.100.100, rewrite admin password.
# usage: py win_sql.py <db_password> <bcrypt_2y_hash>
import sys, socket, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
argv = sys.argv[:]
sys.argv = ["x", "127.0.0.1", "3306"]
import exp_bxs
sys.argv = argv
PW = argv[1]
HASH = argv[2]
SRC = "192.168.100.100"
orig = exp_bxs.socket.create_connection
def create(addr, timeout=15, *a, **k):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((SRC, 0)); s.settimeout(timeout); s.connect(addr); return s
exp_bxs.socket.create_connection = create
c = exp_bxs.Conn("192.168.100.101", 3306, "cloud", PW, timeout=30)
print("CURRENT_USER:", c.query("SELECT CURRENT_USER()"))
try: c.query("DELETE FROM cloud.tblbannedips")
except Exception: pass
c.query("UPDATE cloud.tbladmins SET password='%s', passwordhash='%s', loginattempts=0, disabled=0 WHERE id=1" % (HASH, HASH))
print("admin:", c.query("SELECT id,username,password FROM cloud.tbladmins"))
c.close()
