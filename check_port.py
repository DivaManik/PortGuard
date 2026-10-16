import socket, time
s = socket.socket()
s.settimeout(5)
t = time.time()
r = s.connect_ex(('192.168.10.1', 22))
print(f'errno={r}, waktu={time.time()-t:.3f}s')
s.close()
