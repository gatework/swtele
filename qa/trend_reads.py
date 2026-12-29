"""Count successful payload reads made by the single-device Go CLI benchmark."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[1]

TRACE_READ = """
func qaRead(path string, size int) {
    log := os.Getenv("SWTELE_QA_READS")
    root := os.Getenv("SWTELE_QA_DATA") + string(os.PathSeparator)
    if log == "" || !strings.HasPrefix(path, root) {
        return
    }
    file, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
    if err != nil { panic(err) }
    if err := json.NewEncoder(file).Encode(struct{ Path string; Size int }{path, size}); err != nil {
        panic(err)
    }
    if err := file.Close(); err != nil { panic(err) }
}
"""

TRACE_RANGE = """
func qaReadAt(file *os.File, payload []byte, offset int64) (int, error) {
    size, err := file.ReadAt(payload, offset)
    if size > 0 { qaRead(file.Name(), size) }
    return size, err
}
"""


def with_imports(source):
    imports = [f'"{pkg}"' for pkg in ("encoding/json", "strings", "os")
               if f'"{pkg}"' not in source]
    return source.replace("import (", "import (\n" + "\n".join(imports), 1)


def disk_source(tmp, env):
    module = "github.com/gatework/netops/v2"
    root = Path(subprocess.check_output(
        ["go", "list", "-f", "{{.Module.Dir}}", module + "/store/disk"],
        cwd=REPO, text=True).strip())
    cache = Path(subprocess.check_output(
        ["go", "env", "GOMODCACHE"], cwd=REPO, text=True).strip())
    if cache.resolve() in root.resolve().parents:
        # Go forbids overlays in the module cache. Bind a disposable copy
        # of the same version without changing the project or shared cache.
        root = shutil.copytree(root, tmp / "netops")
        env["GOWORK"] = str(tmp / "go.work")
        subprocess.run(["go", "work", "init", str(REPO)], cwd=tmp, env=env, check=True)
        subprocess.run(["go", "work", "edit", f"-replace={module}={root}"],
                       cwd=tmp, env=env, check=True)
    return root / "store" / "disk" / "disk.go"


def instrument(disk):
    source = with_imports(disk.read_text())
    pos = source.index("sum := sha256.Sum256(body)", source.index("func ReadFile("))
    full_read = source[:pos] + "qaRead(path, len(body))\n" + source[pos:]

    metrics = REPO / "adapter/store/metrics_index.go"
    source = with_imports(metrics.read_text())
    if source.count("f.ReadAt(") != 2:
        raise RuntimeError("Review the metrics header and member range read sites.")
    range_read = source.replace("f.ReadAt(", "qaReadAt(f,")
    return {disk: full_read + TRACE_READ, metrics: range_read + TRACE_READ + TRACE_RANGE}


def main():
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        env = dict(os.environ, SWTELE_QA_TRACE="1")
        replacements = {}
        for original, content in instrument(disk_source(tmp, env)).items():
            copy = tmp / original.name
            copy.write_text(content)
            replacements[str(original)] = str(copy)
        overlay = tmp / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        subprocess.run(
            ["go", "test", "-overlay", str(overlay), "-run", "^$",
             "-bench", "^BenchmarkSingleDeviceTrend$", "-benchtime=1x",
             "-count=1", "./internal/cli"],
            cwd=REPO, env=env, check=True)


if __name__ == "__main__":
    main()
