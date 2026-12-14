from netconverter_cli.branding import PRODUCT, banner


def test_terminal_setup_identifies_the_local_client(tmp_path):
    assert PRODUCT == "NetConverter Terminal"
    assert banner(tmp_path).plain.startswith("◆ NetConverter Terminal  v")


def test_version_sync_updates_terminal_banner(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    from shutil import copyfile

    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = scripts / "sync_readme_version.py"
    copyfile(Path(__file__).resolve().parents[1] / "scripts" / script.name, script)
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n', encoding="utf-8")
    readme = tmp_path / "README.md"
    readme.write_text("◆ NetConverter Terminal  v1.2.2", encoding="utf-8")
    subprocess.run([sys.executable, str(script)], check=True)
    assert readme.read_text(encoding="utf-8") == "◆ NetConverter Terminal  v1.2.3"
