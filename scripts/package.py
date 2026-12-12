from pathlib import Path
from zipfile import ZipFile,ZIP_DEFLATED
root=Path(__file__).resolve().parents[1]
archive=root.parent/(root.name+".zip")
with ZipFile(archive,"w",ZIP_DEFLATED) as z:
    for f in root.rglob("*"):
        if not f.is_file() or f.name==".env" or "__pycache__" in f.parts or f.suffix==".pyc": continue
        z.write(f,Path(root.name)/f.relative_to(root))
with ZipFile(archive) as z:
    assert z.testzip() is None
    assert not any(Path(name).name==".env" for name in z.namelist())
print(f"Created and verified {archive} ({len(z.namelist())} files)")
