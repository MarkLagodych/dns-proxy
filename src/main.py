from .args import parse_args
from .blocklist import Blocklist

from os import EX_CONFIG, EX_USAGE
from sys import stderr

try:
    args = parse_args()
except SystemExit as e:
    # The argument parser prints the error message or help text by itself

    if e.code == 0:
        exit(0)
    else:
        exit(EX_USAGE)

global_blocklist = Blocklist()
for blocklist_file in args.blocklist:
    try:
        blocklist = Blocklist.load(blocklist_file)
    except Exception as e:
        print(str(e), file=stderr)
        exit(EX_CONFIG)

    global_blocklist = global_blocklist.union(Blocklist.load(blocklist_file))
