import argparse,json
from .core import ivanti_case,synthetic_case,context_package
def main():
 p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
 i=s.add_parser("ivanti"); i.add_argument("--a",action="store_true"); i.add_argument("--b",action="store_true"); i.add_argument("--patched",action="store_true"); i.add_argument("--missing-evidence",action="store_true")
 x=s.add_parser("synthetic"); x.add_argument("--no-a",action="store_true"); x.add_argument("--no-b",action="store_true"); x.add_argument("--control",action="store_true"); x.add_argument("--missing-evidence",action="store_true")
 s.add_parser("context"); a=p.parse_args()
 if a.cmd=="ivanti": out=ivanti_case(a.a,a.b,a.patched,not a.missing_evidence)
 elif a.cmd=="synthetic": out=synthetic_case(not a.no_a,not a.no_b,a.control,not a.missing_evidence)
 else: out=context_package()
 print(json.dumps(out,indent=2))
if __name__=="__main__": main()
