@echo off
cd /d "%~dp0"
python node_tool_gui.py
if errorlevel 1 pause
