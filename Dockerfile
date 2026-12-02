# SyncStream Browser Worker
# Python 3.12 + Official Google Chrome Stable

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    NODE_OPTIONS="--max-old-space-size=128" \
    BROWSER_WORKER_HOST=0.0.0.0 \
    BROWSER_WORKER_PORT=8090 \
    BROWSER_CHANNEL=chrome \
    CHROME_EXECUTABLE_PATH=/usr/bin/google-chrome-stable \
    SCREENCAST_QUALITY=50 \
    SCREENCAST_MAX_WIDTH=960 \
    SCREENCAST_MAX_HEIGHT=540 \
    SCREENCAST_FORMAT=jpeg \
    SCREENCAST_EVERY_NTH_FRAME=3 \
    FILTER_AUTO_UPDATE=true

WORKDIR /app

# Install the official Google Chrome Stable repository and runtime libraries.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gnupg \
    fonts-liberation \
    libasound2 \
    libatomic1 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libatspi2.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libu2f-udev \
    libvulkan1 \
    libx11-6 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    xdg-utils \
    && mkdir -p /usr/share/keyrings \
    && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
       | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" \
       > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends google-chrome-stable \
    && rm -rf /var/lib/apt/lists/*

# Install the Python dependencies declared by this project and verify Playwright's Node.js driver.
COPY requirements.txt ./
RUN python -m pip install --upgrade pip \
    && python -m pip install -r requirements.txt \
    && python -c "import subprocess; from playwright._impl._driver import compute_driver_executable; exe = compute_driver_executable(); node_bin = exe[0] if isinstance(exe, tuple) else exe; subprocess.run([node_bin, '--version'], check=True)"

# Copy the worker source after dependencies are installed.
COPY . .

# Run as a non-root user; do not disable Chrome's sandbox.
RUN useradd --create-home --shell /usr/sbin/nologin worker \
    && chown -R worker:worker /app

ENV HOME=/home/worker
USER worker

EXPOSE 8090

# Render may provide PORT. Locally, use BROWSER_WORKER_PORT or 8090.
# Keep one worker because active browser sessions are stored in memory.
CMD ["sh", "-c", "exec uvicorn worker_app:app --host 0.0.0.0 --port \"${PORT:-${BROWSER_WORKER_PORT:-8090}}\" --workers 1"]
