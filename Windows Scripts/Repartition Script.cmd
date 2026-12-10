@echo off
reagentc /disable

echo Available Disks:
echo list disk > "%TEMP%\list_disks.txt"
diskpart /s "%TEMP%\list_disks.txt"
del "%TEMP%\list_disks.txt"
echo.

set /p disknum=Enter the disk number: 

echo Available Partitions on Disk %disknum%:
echo select disk %disknum% > "%TEMP%\list_parts.txt"
echo list partition >> "%TEMP%\list_parts.txt"
diskpart /s "%TEMP%\list_parts.txt"
del "%TEMP%\list_parts.txt"
echo.

set /p partnum=Enter the partition number to delete: 

echo select disk %disknum% > "%TEMP%\diskpart_script.txt"
echo select partition %partnum% >> "%TEMP%\diskpart_script.txt"
echo delete partition override >> "%TEMP%\diskpart_script.txt"
diskpart /s "%TEMP%\diskpart_script.txt"
del "%TEMP%\diskpart_script.txt"
echo Partition %partnum% on disk %disknum% was deleted.
pause
