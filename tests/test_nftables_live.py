"""
Runs the real `nft` and sends real pings, in throwaway network namespaces.
Needs Linux, root and PHANTOMFLOW_NFT_TEST=1. It re-executes itself under
`unshare --net`, so the machine's own firewall is never touched.
"""
import asyncio
import ipaddress
import os
import subprocess
import sys
import time

import pytest

from pipeline import active_response as ar

pytestmark = pytest.mark.skipif(os.getenv("PHANTOMFLOW_NFT_TEST") != "1", reason="set PHANTOMFLOW_NFT_TEST=1 (Linux, root)")

PEER4, PEER6 = "10.99.0.2", "fd99::2"


def sh(*args):
    subprocess.run(args, check=True)


def ping(ip):
    return subprocess.run(["ping", "-c1", "-W1", ip], stdout=subprocess.DEVNULL).returncode == 0


def scenario():
    """Runs inside a new network namespace, with a second one as the remote host."""
    peer = subprocess.Popen(["unshare", "--net", "sleep", "60"])
    try:
        time.sleep(0.5)
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", "pf0", "type", "veth", "peer", "name", "pf1", "netns", str(peer.pid))
        for prefix, dev, host in ((), "pf0", 1), (("nsenter", "-t", str(peer.pid), "-n"), "pf1", 2):
            sh(*prefix, "ip", "addr", "add", f"10.99.0.{host}/24", "dev", dev)
            sh(*prefix, "ip", "-6", "addr", "add", f"fd99::{host}/64", "dev", dev, "nodad")
            sh(*prefix, "ip", "link", "set", dev, "up")
        sh("ip", "route", "add", "default", "via", "10.99.0.254")
        time.sleep(1)

        provider = ar.NftablesProvider()
        assert ipaddress.ip_address("10.99.0.254") in provider.protected(), "gateway not found"
        for own in "10.99.0.1", "fd99::1", "10.99.0.254":
            try:
                ar.check_not_protected(ar.parse_ip(own), provider.protected())
            except ar.ProtectedTarget:
                continue
            raise AssertionError(f"{own} was not protected")

        for text in PEER4, PEER6:
            ip = ar.parse_ip(text)
            ar.check_not_protected(ip, provider.protected())
            assert ping(text), f"{text} should answer before the block"
            asyncio.run(provider.block(ip, 600))
            assert not ping(text), f"{text} still answers while blocked"
            asyncio.run(provider.unblock(ip))
            assert ping(text), f"{text} does not answer after the undo"
            asyncio.run(provider.unblock(ip))  # undo of an entry that is gone is not an error

        ip = ar.parse_ip(PEER4)
        asyncio.run(provider.block(ip, 600))
        asyncio.run(provider.block(ip, 2))  # a new block replaces the old timeout
        asyncio.run(provider.block(ar.parse_ip(PEER6), 600))
        assert not ping(PEER4)
        time.sleep(3)
        assert ping(PEER4), "the block did not expire by itself"
        assert not ping(PEER6), "another block was lost"
        rules = subprocess.run(["nft", "list", "chain", "inet", "phantomflow", "input"], capture_output=True, text=True).stdout
        assert rules.count("drop") == 4, "rules were duplicated"
    finally:
        peer.kill()


def test_real_nft_blocks_expires_and_undoes():
    code = "from tests.test_nftables_live import scenario; scenario()"
    subprocess.run(["unshare", "--net", sys.executable, "-c", code], check=True, timeout=60)
