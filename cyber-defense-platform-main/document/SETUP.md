# AEGIS-AI — Full Setup Guide (New Machine)

## Prerequisites (install these first)

- Node.js 18+ → https://nodejs.org
- Python 3.11+ → https://python.org
- Ollama → https://ollama.com/download
- Git → https://git-scm.com

---

## Step 1 — Set Ollama models to custom location (do this BEFORE pulling any model)

Open PowerShell as Administrator:

```powershell
# Set permanent system environment variable
[System.Environment]::SetEnvironmentVariable("OLLAMA_MODELS", "E:\I Tools\LLMs\Ollama\Models", "Machine")

# Verify it saved correctly
[System.Environment]::GetEnvironmentVariable("OLLAMA_MODELS", "Machine")
# Should print: E:\I Tools\LLMs\Ollama\Models
```

> If you want a different drive/folder, change the path. Just be consistent.

---

## Step 2 — Start Ollama with the custom path and pull the model

Open a NEW PowerShell window (so env var is loaded):

```powershell
# Kill any existing Ollama instance
taskkill /f /pid (Get-NetTCPConnection -LocalPort 11434).OwningProcess 2>$null

# Start Ollama with custom model path
$env:OLLAMA_MODELS = "E:\I Tools\LLMs\Ollama\Models"
ollama serve
```

Open a SECOND PowerShell window and pull the model:

```powershell
$env:OLLAMA_MODELS = "E:\I Tools\LLMs\Ollama\Models"
ollama pull llama3.1
```

Wait for download to complete (~5GB, depends on internet speed).

Verify:

```powershell
ollama list
# Should show: llama3.1:latest
```

---

## Step 3 — Clone the repo

```powershell
cd E:\PROJECTS   # or wherever you want it
git clone https://github.com/YOUR_USERNAME/aegis-ai.git
cd aegis-ai
```

---

## Step 4 — Backend setup

```powershell
cd backend

# Create virtual environment
python -m venv backendsrc

# Activate it
backendsrc\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Create .env file (copy from .env.example or create manually)
copy .env.example .env
```

Edit `.env` and set your values:

```
SECRET_KEY=your-secret-key-here
OLLAMA_URL=http://localhost:11434
```

Start the backend:

```powershell
uvicorn app.main:app --reload --port 8000
```

---

## Step 5 — Frontend setup

Open a NEW PowerShell window:

```powershell
cd E:\PROJECTS\aegis-ai\frontend

# Install dependencies
npm install

# Start dev server
npm run dev
```

App will be live at: http://localhost:5173

---

## Step 6 — Verify everything works

1. Ollama running → `ollama list` shows `llama3.1:latest`
2. Backend running → http://localhost:8000/docs should show Swagger UI
3. Frontend running → http://localhost:5173 should show AEGIS-AI login
4. Login with: `admin` / `password` (or whatever your seed data has)
5. Open AI sidebar → ask "hi" → should respond

---

## Every time you start (after initial setup)

Save this as `start-aegis.ps1` on your desktop:

```powershell
# start-aegis.ps1 — run this every time you want to start AEGIS-AI

# 1. Kill any existing Ollama and restart with correct model path
taskkill /f /pid (Get-NetTCPConnection -LocalPort 11434).OwningProcess 2>$null
Start-Sleep 2
$env:OLLAMA_MODELS = "E:\I Tools\LLMs\Ollama\Models"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "`$env:OLLAMA_MODELS = 'E:\I Tools\LLMs\Ollama\Models'; ollama serve"
Start-Sleep 4

# 2. Start backend
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd E:\PROJECTS\aegis-ai\backend; backendsrc\Scripts\activate; uvicorn app.main:app --reload --port 8000"
Start-Sleep 2

# 3. Start frontend
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd E:\PROJECTS\aegis-ai\frontend; npm run dev"

Write-Host "AEGIS-AI starting..." -ForegroundColor Cyan
Write-Host "Frontend: http://localhost:5173" -ForegroundColor Green
Write-Host "Backend:  http://localhost:8000" -ForegroundColor Green
Write-Host "Ollama:   http://localhost:11434" -ForegroundColor Green
```

Run it:

```powershell
# Allow scripts to run (first time only)
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# Then just double-click the file or run:
.\start-aegis.ps1
```

---

## Updating from GitHub (git pull)

```powershell
cd E:\PROJECTS\aegis-ai
git pull

# If backend dependencies changed:
cd backend
backendsrc\Scripts\activate
pip install -r requirements.txt

# If frontend dependencies changed:
cd ..\frontend
npm install
```

---

## Troubleshooting

| Problem                                | Fix                                                                      |
| -------------------------------------- | ------------------------------------------------------------------------ |
| `ollama list` shows `llama3.2:1b` only | Env var not set — redo Step 1 and Step 2                                 |
| `Failed to fetch` in AI chat           | Ollama not running, or wrong model in `ai_chat.py`                       |
| Port 11434 already in use              | `taskkill /f /pid (Get-NetTCPConnection -LocalPort 11434).OwningProcess` |
| Backend crashes on start               | Check `.env` file exists, venv activated                                 |
| `npm run dev` fails                    | Run `npm install` first                                                  |
| Login fails                            | Check backend is running on port 8000                                    |
