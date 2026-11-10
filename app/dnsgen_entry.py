"""Run upstream DNSGen using tldextract's bundled suffix snapshot, offline."""
import tldextract
from dnsgen.cli import main

tldextract.extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
main()
