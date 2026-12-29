@echo off
title SMAC - Smart Missing Articles Centre
cd /d "%~dp0"

echo ==========================================
echo SMAC - Smart Missing Articles Centre
echo ==========================================
echo.
echo Starting SMAC...
echo If Streamlit is not installed, first run:
echo python -m pip install -r requirements.txt
echo.
python -m streamlit run app.py

pause
