# Cifra la pagina y la sube a GitHub Pages.
# Uso: abre PowerShell en esta carpeta y ejecuta  .\publicar.ps1
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

node cifrar.mjs
if ($LASTEXITCODE -ne 0) { exit 1 }

git add -A
git diff --cached --quiet
if ($LASTEXITCODE -eq 0) {
    Write-Host "No hay cambios que subir."
    exit 0
}
git commit -m "Actualizar pagina"
git push
Write-Host ""
Write-Host "Listo. La pagina se actualiza en 1-2 minutos:"
Write-Host "https://matethrone10-droid.github.io/mi-mundo/"
