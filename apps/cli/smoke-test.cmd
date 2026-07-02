@echo off
setlocal enabledelayedexpansion

:: Smoke test for forensic-email-cli.js.
:: Runs the CLI against one email from each test-emails\ subdirectory and
:: asserts on the output.  Exits with code 1 if any check fails.
::
:: Uses && / || instead of subroutines to avoid cmd goto :eof quirks.

set "CLI=%~dp0forensic-email-cli.js"
set "EMAIL_DIR=%~dp0..\..\test-emails"
set /a PASS=0
set /a FAIL=0

set "OUT=%TEMP%\forensic-smoke-out.tmp"
set "ERR=%TEMP%\forensic-smoke-err.tmp"

:: -----------------------------------------------------------------------
:: Helper macros (defined as variables so they can be used inline)
::   %CHK_OUT%  - check that %OUT% contains the string in _S, label in _L
::   %CHK_ERR%  - same but for %ERR%
:: -----------------------------------------------------------------------

:: Rather than macros, each check is two lines:
::   1. findstr (or set _RC) to produce ERRORLEVEL
::   2. &&/|| to record PASS/FAIL

:: -----------------------------------------------------------------------
:: phishing -- complete authentication failure
:: -----------------------------------------------------------------------
echo.
echo phishing -- complete authentication failure
node "%CLI%" "%EMAIL_DIR%\phishing\complete-auth-failure.eml" > "%OUT%" 2> "%ERR%"
set _RC=!ERRORLEVEL!
if !_RC!==0 (set /a PASS+=1 & echo   PASS  exits successfully) else (set /a FAIL+=1 & echo   FAIL  exits successfully)

findstr /L /C:"Risk Rating:" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  contains Risk Rating:) else (set /a FAIL+=1 & echo   FAIL  contains Risk Rating:)

findstr /L /C:"Risk Rating: CRITICAL" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  risk rating is CRITICAL) else (set /a FAIL+=1 & echo   FAIL  risk rating is CRITICAL)

findstr /L /C:"[ Authentication ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  lists Authentication module) else (set /a FAIL+=1 & echo   FAIL  lists Authentication module)

findstr /L /C:"CRITICAL" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has at least one CRITICAL line) else (set /a FAIL+=1 & echo   FAIL  has at least one CRITICAL line)

:: -----------------------------------------------------------------------
:: legitimate -- clean newsletter
:: -----------------------------------------------------------------------
echo.
echo legitimate -- clean newsletter
node "%CLI%" "%EMAIL_DIR%\legitimate\clean-newsletter.eml" > "%OUT%" 2> "%ERR%"
set _RC=!ERRORLEVEL!
if !_RC!==0 (set /a PASS+=1 & echo   PASS  exits successfully) else (set /a FAIL+=1 & echo   FAIL  exits successfully)

findstr /L /C:"Risk Rating:" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  contains Risk Rating:) else (set /a FAIL+=1 & echo   FAIL  contains Risk Rating:)

findstr /L /C:"Risk Rating: LOW" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  risk rating is LOW) else (set /a FAIL+=1 & echo   FAIL  risk rating is LOW)

findstr /L /C:"No threat indicators found." "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  reports no indicators found) else (set /a FAIL+=1 & echo   FAIL  reports no indicators found)

:: -----------------------------------------------------------------------
:: edge-cases -- all severity levels
:: -----------------------------------------------------------------------
echo.
echo edge-cases -- all severity levels
node "%CLI%" "%EMAIL_DIR%\edge-cases\all-severity-levels.eml" > "%OUT%" 2> "%ERR%"
set _RC=!ERRORLEVEL!
if !_RC!==0 (set /a PASS+=1 & echo   PASS  exits successfully) else (set /a FAIL+=1 & echo   FAIL  exits successfully)

findstr /L /C:"Risk Rating:" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  contains Risk Rating:) else (set /a FAIL+=1 & echo   FAIL  contains Risk Rating:)

findstr /L /C:"Risk Rating: CRITICAL" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  risk rating is CRITICAL) else (set /a FAIL+=1 & echo   FAIL  risk rating is CRITICAL)

findstr /L /C:"Threat Indicators" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  lists Threat Indicators section) else (set /a FAIL+=1 & echo   FAIL  lists Threat Indicators section)

findstr /L /C:"[ Authentication ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has Authentication indicators) else (set /a FAIL+=1 & echo   FAIL  has Authentication indicators)

findstr /L /C:"[ Content Analysis ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has Content Analysis indicators) else (set /a FAIL+=1 & echo   FAIL  has Content Analysis indicators)

findstr /L /C:"[ Credential Harvesting ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has Credential Harvesting indicators) else (set /a FAIL+=1 & echo   FAIL  has Credential Harvesting indicators)

findstr /L /C:"[ Link Analysis ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has Link Analysis indicators) else (set /a FAIL+=1 & echo   FAIL  has Link Analysis indicators)

findstr /L /C:"[ Attachments ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has Attachments indicators) else (set /a FAIL+=1 & echo   FAIL  has Attachments indicators)

findstr /L /C:"[ HTML Manipulation ]" "%OUT%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  has HTML Manipulation indicators) else (set /a FAIL+=1 & echo   FAIL  has HTML Manipulation indicators)

:: -----------------------------------------------------------------------
:: error handling -- missing file
:: -----------------------------------------------------------------------
echo.
echo error handling -- missing file
node "%CLI%" "%EMAIL_DIR%\nonexistent\file.eml" > "%OUT%" 2> "%ERR%"
set _RC=!ERRORLEVEL!
if !_RC! NEQ 0 (set /a PASS+=1 & echo   PASS  exits with non-zero code) else (set /a FAIL+=1 & echo   FAIL  exits with non-zero code)

findstr /L /C:"File not found" "%ERR%" >nul 2>&1
if !ERRORLEVEL!==0 (set /a PASS+=1 & echo   PASS  prints File not found to stderr) else (set /a FAIL+=1 & echo   FAIL  prints File not found to stderr)

:: -----------------------------------------------------------------------
:: Summary
:: -----------------------------------------------------------------------
echo.
echo --------------------------------------------------
if !FAIL!==0 (
    echo !PASS! passed, !FAIL! failed
    exit /b 0
) else (
    echo !PASS! passed, !FAIL! failed
    exit /b 1
)
