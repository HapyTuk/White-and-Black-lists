@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

echo ========================================================
echo   VPN Sub Engine - Авто-публикация на GitHub (1-клик)
echo ========================================================
echo.

cd /d "%~dp0"

set /p GH_USER="Введите ваш GitHub логин (username): "
if "%GH_USER%"=="" (
    echo [Ошибка] Логин не может быть пустым.
    pause
    exit /b 1
)

set /p GH_REPO="Введите имя репозитория [по умолчанию: vpn-sub-engine]: "
if "%GH_REPO%"=="" set GH_REPO=vpn-sub-engine

echo.
echo Если в системе ещё не настроена авторизация Git, введите Personal Access Token (classic с правом repo).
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
echo Отправка файлов в ветку main...
git push -u origin main
set PUSH_ERR=%errorlevel%

:: Удаляем токен из сохранённого remote URL в целях безопасности
git remote set-url origin "https://github.com/%GH_USER%/%GH_REPO%.git"

if not "%PUSH_ERR%"=="0" (
    echo.
    echo [Ошибка] Не удалось отправить файлы. Проверьте, что репозиторий %GH_USER%/%GH_REPO% создан на GitHub и токен верный.
    pause
    exit /b %PUSH_ERR%
)

echo.
echo ========================================================
echo   ГОТОВО! Файлы успешно загружены на GitHub.
echo ========================================================
echo.
echo Не забудьте включить права записи для Actions:
echo   Settings ^> Actions ^> General ^> Workflow permissions ^> Read and write permissions ^> Save
echo   Затем: Actions ^> Update VPN Subscriptions ^> Run workflow
echo.
echo Ваши готовые ссылки на подписки:
echo   1. Единый профиль (Hiddify / sing-box):
echo      https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub_auto.json
echo   2. Base64 подписка (v2rayNG / v2rayN / Streisand / Hiddify):
echo      https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub.txt
echo   3. Только белые списки [WL]:
echo      https://raw.githubusercontent.com/%GH_USER%/%GH_REPO%/main/sub_wl.txt
echo.
pause
