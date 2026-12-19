"""Exercise the actual guard's blocking protocol using only a temporary directory."""
from pathlib import Path
import tempfile, subprocess, os
root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    exe = path/'watch'
    subprocess.run(['cc','-std=gnu11','-Wall','-Wextra','-Werror','-O2',
                    root/'Guard/Control.c',root/'Tests/Guard/main.c','-o',exe],check=True)
    def run(data):
        return subprocess.run([exe,path],input=data,stdout=subprocess.PIPE,timeout=4)
    for data,expected in [
        (b'',b'R0 0 0 0\n'),
        (b'ARM\n',b'R1 1 0 0\n'),
        (b'ARM\nD100\n',b'R1 2 0 100\n'),
        (b'ARM\nD100\nP1234\n',b'R1 2 1234 100\n'),
        (b'ARM\nD100\nP1234\nSTOP\n',b'R0 4 1234 100\n'),
        (b'ARM\nD100\nP1234\nROTATE\n',b'R1 3 0 0\n'),
        (b'ARM\nD100\nP1234\nROTATE\nSTOP\n',b'R0 4 0 0\n'),
        (b'ARM\nD100\nP0\n',b'R1 2 0 100\n'),
        (b'ARM\nD100\nP2147483648\n',b'R1 2 0 100\n'),
        (b'ARM\nD100\nP55\nP99\n',b'R1 2 55 100\n'),
        (b'ARM\nD100\nP55\nST',b'R1 2 55 100\n'),
        (b'ARM\nP12\n',b'R1 1 0 0\n'),
    ]:
        out=run(data)
        assert not out.returncode and out.stdout==expected,(out,expected)
    owner=subprocess.Popen([exe,path],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    assert owner.stdout.read(1)==b'R'
    assert run(b'').returncode==1
    assert owner.communicate(b'ARM\nD7\nP101\n',timeout=3)[0]==b'1 2 101 7\n'
    assert not run(b'STOP\n').returncode
    lock=path/'Session.lock'
    lock.unlink()
    lock.symlink_to(exe)
    assert run(b'').returncode==1
    lock.unlink()
    os.chmod(path,0o755)
    assert run(b'').returncode==1
    print('OK · crash, mount, client exit, clean stop, rotation, invalid input, concurrency and permissions')
