#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin LC_ALL=C TZ=UTC HOME=/tmp USER=knix
mkdir /tmp/input
cd /tmp/input
git -c init.defaultBranch=main init -q --template= repo
echo knix-committed > repo/a
git -C repo add a
GIT_AUTHOR_DATE='2020-01-01T00:00:00+0000' GIT_COMMITTER_DATE='2020-01-01T00:00:00+0000' git -C repo -c user.name=Test -c user.email=test@example.invalid commit -qm 'first test'
git init --template= --bare -q -b main sink
sqlite3 sample.db 'CREATE TABLE counts(v INTEGER); INSERT INTO counts VALUES(17),(25);'
echo 'extern int add(int,int); int main(void){return add(17,25);}' > main.c
echo 'int add(int a,int b){return a+b;}' > add.c
gcc -O2 -c add.c
gcc -O2 -c main.c
gcc -O2 main.o add.o -o native-result
printf '.text\n.globl _start\n_start:\n mov $60,%%eax\n mov $42,%%edi\n syscall\n' > exit.S
as exit.S -o exit.o
/usr/lib/postgresql/15/bin/initdb -D pg --no-locale -E UTF8 -L /usr/share/postgresql/15 -U knix >&2
printf "SELECT 17+25 AS answer;\n" | /usr/lib/postgresql/15/bin/postgres --single -D pg postgres >&2
/usr/bin/python3 -B - <<'PY'
from pathlib import Path
import zipfile,sys
with zipfile.ZipFile(sys.stdout.buffer,'w',compression=zipfile.ZIP_DEFLATED) as z:
 for p in sorted(Path('.').rglob('*')):
  if p.is_file() or p.is_dir():
   z.write(p)
PY
