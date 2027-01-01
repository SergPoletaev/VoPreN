"""Assemble only exact, successfully tested release files. No network access."""
import hashlib, json, os, shutil, zipfile
from pathlib import Path

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def require(value, message):
    if not value:
        raise SystemExit(message)

package=Path("candidate-package")
evidence=Path("smoke-evidence")
out=Path("release-assets")
exe="VoPreN_1.0.2_WINDOWS-X64.exe"
info=json.loads((package/"build-info.json").read_text(encoding="utf-8-sig"))
reports=list(evidence.rglob("smoke-report.json"))
require(len(reports)==1, "Exactly one smoke receipt required")
report=json.loads(reports[0].read_text(encoding="utf-8-sig"))
actual=digest(package/exe)
run=os.environ["GITHUB_RUN_ID"]
commit=os.environ["GITHUB_SHA"]
artifact=os.environ["EXPECTED_ARTIFACT"]
require(info["integration_commit"]==commit and str(info["run_id"])==run, "Build identity mismatch")
require(info["release_channel"]=="stable" and info["release_approved"] is True and info["signed"] is False and info["experimental_native_vless_enabled"] is False, "Stable policy mismatch")
require(info["operator_test_fast_startup_passed"] is True and info["operator_test_commit"]=="26b5a3fa0e491e8549534e1e077ca5f6b4458579" and info["operator_test_installer_sha256"]=="a0b50c77c48a307ad42504ac4168ace3734819ff3272db8463ef0eaf9467de51", "Accepted pilot mismatch")
require(info["installer_sha256"]==actual and (package/"SHA256SUMS.txt").read_text().strip()==f"{actual}  {exe}", "Installer digest mismatch")
require(info["source_patch_sha256"]==digest(package/"source-changes.patch"), "Corresponding source patch digest mismatch")
require(str(report["candidate_run"])==run and report["candidate_commit"]==commit and str(report["artifact_id"])==artifact and report["installer_sha256"]==actual, "Smoke receipt identity mismatch")
require(report["passed"] is True and report["error"] is None, "Functional smoke did not pass")
for name in ("checksum","clean_lifecycle_passed","clean_install","service_stop_clean","service_restart","registered_maintenance_checked","uninstall","no_services_after_uninstall","no_processes_after_uninstall","uninstall_registry_absent","synthetic_settings_retained","live_routes_passed","awg_daemon_reconnect_passed","awg_data_path_verified","pilot_native_disabled_verified","native_service_probe_passed"):
    require(report.get(name) is True, f"Missing required smoke evidence: {name}")
out.mkdir()
for name in (exe,"SHA256SUMS.txt","build-info.json","source-changes.patch","LICENSE.txt"):
    shutil.copyfile(package/name,out/name)
with zipfile.ZipFile(out/"VoPreN-1.0.2-Stable-runtime-evidence.zip","w",compression=zipfile.ZIP_DEFLATED) as z:
    for p in sorted(evidence.rglob("*")):
        if p.is_file():
            z.write(p,p.relative_to(evidence))
receipt={"version":"1.0.2","stable_installer_sha256":actual,"source_patch_sha256":info["source_patch_sha256"],"integration_commit":commit,"run_id":run,"artifact_id":artifact,"functional_smoke_passed":True,"operator_test_fast_startup_passed":True,"operator_test_installer_sha256":info["operator_test_installer_sha256"],"operator_test_commit":info["operator_test_commit"],"operator_stable_installer_verified":False,"real_premium_tunnel_verified_by_ci":False}
(out/"release-verification.json").write_text(json.dumps(receipt,indent=2)+"\n")
notes=Path("docs/stable-1.0.2.md").read_text(encoding="utf-8")
notes+=f"\n## Integrity / Целостность\n\nSHA-256 EXE: `{actual}`\n\nSource integration commit: `{commit}`\n\n[CI exact stable build and smoke](https://github.com/SergPoletaev/VoPreN/actions/runs/{run})\n"
Path("release-notes.md").write_text(notes,encoding="utf-8")
print(json.dumps(receipt,indent=2))
