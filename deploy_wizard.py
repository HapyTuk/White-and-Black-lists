"""Interactive 1-click GitHub deploy & Actions setup wizard (replaces fragile batch logic)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from scraper import load_existing_vps_nodes

GH_USER = "HapyTuk"
GH_REPO = "White-and-Black-lists"
REMOTE_URL = f"https://github.com/{GH_USER}/{GH_REPO}.git"
REPO_DIR = Path(__file__).resolve().parent


def _run(cmd: list[str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_DIR),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
    )


def _check_github_reachability() -> bool:
    r = _run(["curl.exe", "-sI", "--max-time", "6", "https://github.com"], capture=True)
    return r.returncode == 0 and bool(r.stdout.strip())


def _print_links() -> None:
    base = f"https://raw.githubusercontent.com/{GH_USER}/{GH_REPO}/main"
    print("\nГотовые ссылки для Hiddify / v2rayNG / v2rayN:")
    print(f"  1. Основная (открытые URI + заголовки):\n     {base}/VPS")
    print(f"  2. Единый профиль sing-box / Hiddify (авто-выбор):\n     {base}/sub_auto.json")
    print(f"  3. Base64-подписка:\n     {base}/sub_base64.txt")
    print(f"  4. Только белые списки [WL]:\n     {base}/sub_wl.txt")


def open_actions_pages() -> int:
    print("=======================================================================")
    print("  ВКЛЮЧЕНИЕ АВТООБНОВЛЕНИЯ (24/7 каждые 30 минут) НА GITHUB")
    print("=======================================================================")
    print("\nСейчас в браузере откроются 2 вкладки вашего репозитория:\n")
    print("  ВКЛАДКА 1 (Права робота):")
    print('    Пролистайте вниз до "Workflow permissions"')
    print("    Выберите: (o) Read and write permissions")
    print("    Нажмите:  [Save]\n")
    print("  ВКЛАДКА 2 (Первый запуск):")
    print('    Слева нажмите "Update VPN Subscriptions"')
    print('    Справа нажмите кнопку "Run workflow" -> "Run workflow"')
    print("    Через 3-5 минут в корне появятся свежие серверы!")
    _print_links()

    webbrowser.open(f"https://github.com/{GH_USER}/{GH_REPO}/settings/actions")
    time.sleep(1.0)
    webbrowser.open(f"https://github.com/{GH_USER}/{GH_REPO}/actions/workflows/update_sub.yml")
    return 0


def _preserve_remote_vps() -> None:
    show = _run(["git", "show", "origin/main:VPS"], capture=True)
    if show.returncode != 0 or not show.stdout.strip():
        return
    tmp_path = REPO_DIR / "_tmp_old_vps.txt"
    try:
        tmp_path.write_text(show.stdout, encoding="utf-8")
        old_nodes = load_existing_vps_nodes(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    if not old_nodes:
        return
    cur_path = REPO_DIR / "VPS"
    cur_nodes = load_existing_vps_nodes(cur_path)
    cur_keys = {n.dedup_key() for n in cur_nodes}
    to_add = [n.to_uri() for n in old_nodes if n.dedup_key() not in cur_keys]
    if not to_add:
        return

    cur_text = cur_path.read_text(encoding="utf-8") if cur_path.exists() else ""
    sep = "" if (not cur_text or cur_text.endswith("\n")) else "\n"
    cur_path.write_text(cur_text + sep + "\n".join(to_add) + "\n", encoding="utf-8")
    _run(["git", "add", "VPS"])
    _run(["git", "commit", "-m", "Preserve existing VPS keys before initial sync"])
    print(f"    Сохранено старых ключей из облачного VPS: {len(to_add)}")


def deploy_interactive() -> int:
    print("=======================================================================")
    print(f"  1-КЛИК ЗАГРУЗКА НА GITHUB: {GH_USER}/{GH_REPO}")
    print("=======================================================================")
    print()

    _run(["git", "branch", "-M", "main"])
    _run(["git", "remote", "remove", "origin"], capture=True)
    _run(["git", "remote", "add", "origin", REMOTE_URL])

    # 1. Check network connectivity
    while True:
        print("[1/4] Проверка связи с github.com...")
        if _check_github_reachability():
            print("      Связь с github.com есть!\n")
            break
        print("\n[!] Нет доступа к github.com с этого ПК.")
        print("    Включите VPN на компьютере и нажмите Enter для повтора")
        ans = input("    (или введите s чтобы пропустить проверку): ").strip().lower()
        if ans == "s":
            break

    # 2. Authenticate and fetch origin
    print("[2/4] Авторизация в GitHub (через браузер или токен)...")
    fetch = _run(["git", "fetch", "origin"], capture=True)
    if fetch.returncode != 0:
        print("\nЕсли окно браузера не появилось или вход не завершился,")
        print("создайте одноразовый токен GitHub (галочки repo + workflow уже отмечены):")
        open_tok = input("Открыть страницу создания токена в браузере? [Y/n]: ").strip().lower()
        if open_tok != "n":
            webbrowser.open(
                "https://github.com/settings/tokens/new?scopes=repo,workflow&description=vpn-sub-engine"
            )
        token = input("Вставьте токен сюда (или Enter чтобы повторить вход через браузер): ").strip()
        if token:
            _run(["git", "remote", "set-url", "origin", f"https://{GH_USER}:{token}@github.com/{GH_USER}/{GH_REPO}.git"])
        fetch2 = _run(["git", "fetch", "origin"])
        if fetch2.returncode != 0:
            _run(["git", "remote", "set-url", "origin", REMOTE_URL])
            print(f"\n[Ошибка] Не удалось подключиться к {REMOTE_URL}")
            print("Проверьте VPN, наличие репозитория на вашем GitHub и права токена (repo + workflow).")
            return 1

    # 3. Preserve existing VPS keys from origin/main if present
    print("[3/4] Проверка существующих ключей в облачном файле VPS...")
    _preserve_remote_vps()

    # 4. Push main & sync mirror branch if valid
    print("[4/4] Отправка всех файлов в ветку main...")
    push = _run(["git", "push", "-u", "origin", "main"])
    if push.returncode != 0:
        ans = input("\nНа GitHub уже есть другая история в main. Перезаписать её новым движком? [Y/n]: ").strip().lower()
        if ans == "n":
            _run(["git", "remote", "set-url", "origin", REMOTE_URL])
            return 1
        push = _run(["git", "push", "-u", "origin", "main", "--force"])
        if push.returncode != 0:
            _run(["git", "remote", "set-url", "origin", REMOTE_URL])
            print("[Ошибка] Отправка на GitHub не удалась.")
            return 1

    ls_rem = _run(["git", "ls-remote", "--heads", "origin"], capture=True)
    if ls_rem.returncode == 0:
        for line in ls_rem.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2:
                ref = parts[1]
                if ref != "refs/heads/main" and ("https" in ref.lower() or "github" in ref.lower()):
                    chk = _run(["git", "check-ref-format", ref], capture=True)
                    if chk.returncode == 0:
                        print(f"      Зеркалирование в ветку {ref}...")
                        _run(["git", "push", "origin", f"HEAD:{ref}", "--force"], capture=True)

    _run(["git", "remote", "set-url", "origin", REMOTE_URL])
    print("\n=======================================================================")
    print(f"  УСПЕШНО! Код загружен в https://github.com/{GH_USER}/{GH_REPO}")
    print("=======================================================================")
    _print_links()

    open_act = input("\nОткрыть страницы включения автообновления на GitHub прямо сейчас? [Y/n]: ").strip().lower()
    if open_act != "n":
        open_actions_pages()
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--open-actions", action="store_true")
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)

    if args.check_only:
        print(f"OK: Мастер деплоя готов ({GH_USER}/{GH_REPO})")
        return 0
    if args.open_actions:
        return open_actions_pages()
    return deploy_interactive()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nОтменено пользователем.")
        raise SystemExit(1)
    except Exception as exc:
        print(f"\n[Ошибка] {exc}")
        raise SystemExit(1)
