# WatchmanQ QA: pull request demo. Safe to close and delete.
import hashlib

print(hashlib.sha1(b"demo").hexdigest())
print(hashlib.md5(b"demo").hexdigest())
