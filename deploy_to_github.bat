@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

echo =======================================================================
echo   White-and-Black-lists (VPS) - Авто-публикация на GitHub
echo =======================================================================
echo.

cd /d "%~dp0"

set /p GH_USER="Введите ваш GitHub логин [по умолчанию: HapyTuk]: "
if "%GH_USER%"=="" set GH_USER=HapyTuk

set /p GH_REPO="Введите имя репозитория [по умолчанию: White-and-Black-lists]: "
if "%GH_REPO%"=="" set GH_REPO=White-and-Black-lists

set /p GH_TARGET_BRANCH="Целевая ветка-зеркало для VPS (например https/github.com, Enter чтобы пропустить): "

echo.
echo Если в системе ещё не настроена авторизация Git, введите Personal Access Token (classic с правом repo + workflow).
echo Если авторизация уже есть (или хотите войти через браузер), просто нажмите Enter.
set /p GH_TOKEN="GitHub Token (необязательно): "

git branch -M main

git remote remove origin >nul 2>&1
if not "%GH_TOKEN%"=="" (
    git remote add origin "https://%GH_USER%:%GH_TOKEN%@github.com/%GH_USER%/%GH_REPO%.git"
) else (
    git remote add origin "https://github.com/%GH_USER%/%GH_REPO%.git"
)

echo.
echo Отправка файлов в ветку main на https://github.com/%GH_USER%/%GH_REPO% ...
git push -u origin main
set PUSH_ERR=%errorlevel%

if "%PUSH_ERR%"=="0" if not "%GH_TARGET_BRANCH%"=="" (
    git check-ref-format "refs/heads/%GH_TARGET_BRANCH%" >nul 2>&1
    if !errorlevel! equ 0 (
        echo Синхронизация с веткой %GH_TARGET_BRANCH% ...
        git push origin "HEAD:refs/heads/%GH_TARGET_BRANCH%" --force
    ) else (
        echo [Предупреждение] Имя ветки "%GH_TARGET_BRANCH%" содержит недопустимые для Git символы ^(: или //^).
    )
)

:: Удаляем токен из сохранённого remote URL в целях безопасности
git remote set-url origin "https://github.com/%GH_USER%/%GH_REPO%.git"

if not "%PUSH_ERR%"=="0" (
    echo.
    echo [Ошибка] Не удалось отправить файлы. Проверьте, что репозиторий %GH_USER%/%GH_REPO% создан на GitHub и токен имеет права repo+workflow.
    pause
    exit /b %PUSH_ERR%
)

echo.
echo =======================================================================
echo   ГОТОВО! Репозиторий https://github.com/%GH_USER%/%GH_REPO% обновлён.
echo =======================================================================
echo.
echo 1. Включите права записи для GitHub Actions:
echo    Settings ^> Actions ^> General ^> Workflow permissions ^> Read and write permissions ^> Save
echo 2. Запустите первый сбор вручную:
echo    Actions ^> Update VPN Subscriptions ^> Run workflow
echo.
echo Готовые ссылки на подписки (ветка main):
echo   - Основная (открытые URI + заголовки):
echo     https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/VPS
echo   - Дубликат VPS.txt:
echo     https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/VPS.txt
echo   - Единый профиль sing-box / Hiddify (авто-выбор):
echo     https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub_auto.json
echo   - Base64 подписка:
echo     https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub_base64.txt
echo   - Только белые списки [WL]:
echo     https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub_wl.txt
echo.
pause
