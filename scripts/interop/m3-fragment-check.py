"""Validate the first IKE_AUTH response in one isolated strongSwan case log."""

import re
import sys
from pathlib import Path


def check(log):
    # Only one client is active; never count a controller's earlier exchange.
    splits = re.findall(r"splitting IKE message \(\d+ bytes\) into (\d+) fragments", log)
    parts = re.findall(r"generating IKE_AUTH response 1 \[ EF\((\d+)/(\d+)\) \]", log)
    if len(splits) != 1 or int(splits[0]) < 2:
        raise ValueError("expected one fragmented response, split at least twice")
    count = int(splits[0])
    if len(parts) != count or any(
        int(index) != i or int(total) != count
        for i, (index, total) in enumerate(parts, 1)
    ):
        raise ValueError("gateway did not emit one complete first IKE_AUTH fragment set")
    return count


def selftest():
    split = "splitting IKE message (710 bytes) into 2 fragments\n"
    first = "generating IKE_AUTH response 1 [ EF(1/2) ]\n"
    last = "generating IKE_AUTH response 1 [ EF(2/2) ]\n"
    good = split + first + last
    if check(good) != 2:
        raise AssertionError("missed both fragments")
    for bad in ("", split, first + last, split + first, good + first, good + good,
                good.replace("1/2", "2/2"), good.replace("response 1", "response 2"),
                good.replace("2/2", "2/3"), good.replace("into 2", "into 3")):
        try:
            check(bad)
        except ValueError:
            continue
        raise AssertionError("accepted inconsistent fragment evidence")
    print("IKE_AUTH evidence: 1 synthetic pass and 10 rejections")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("expected selftest or a case log")
    if sys.argv[1] == "selftest":
        selftest()
    else:
        count = check(Path(sys.argv[1]).read_text())
        print(f"gateway: PASS (first IKE_AUTH response, {count} encrypted fragments)")
