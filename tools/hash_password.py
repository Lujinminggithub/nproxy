#!/usr/bin/env python3
import base64
import hashlib
import os
import sys

if len(sys.argv) < 2:
    print("usage: hash_password.py <password> [iterations]")
    sys.exit(2)
password = sys.argv[1].encode()
iterations = int(sys.argv[2]) if len(sys.argv) > 2 else 100000
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 32)
print("$pbkdf2-sha256$%d$%s$%s" % (
    iterations,
    base64.b64encode(salt).decode(),
    base64.b64encode(dk).decode(),
))
