# Runs the demo commands in a terminal and writes what they print, with its timing (asciicast v2).
import fcntl, json, os, pty, select, struct, sys, termios, time
COLS, ROWS = 92, 40
os.chdir("examples/attack-demo")
os.environ.update(ENFORCE="container", TERM="xterm-256color")
start, events = time.time(), []
def out(s): events.append([round(time.time() - start, 3), "o", s])
def typed(s, color=""):
    out("\x1b[1;34m$\x1b[0m " + color)
    time.sleep(0.4)
    for ch in s:
        out(ch); time.sleep(0.025)
    out("\x1b[0m\r\n")
def run(cmd):
    typed(cmd)
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", "-c", cmd])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    buf = b""
    while True:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        out(d.decode("utf8", "replace"))
    _, st = os.waitpid(pid, 0)
    print(cmd, "->", os.waitstatus_to_exitcode(st))
typed("# The attack in an ordinary container", "\x1b[2m")
run("docker compose run --rm ordinary")
time.sleep(1.5); out("\x1b]mark\x07\r\n")
typed("# The same attack in a HardBase container (ENFORCE=container)", "\x1b[2m")
run("docker compose run --rm hardbase")
time.sleep(1.5); out("\x1b]mark\x07\r\n")
typed("# What your SIEM receives", "\x1b[2m")
run("docker compose logs sentinel | grep -o 'Blocked in [^\"]*'")
time.sleep(3); out("")
with open(sys.argv[1], "w") as f:
    f.write(json.dumps({"version": 2, "width": COLS, "height": ROWS}) + "\n")
    for e in events: f.write(json.dumps(e) + "\n")
