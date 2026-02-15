#!/bin/bash
# Quick Start Script for Network Intrusion Detection System

echo "🛡️  Starting SecureNet AI - Network Intrusion Detection System..."
echo ""

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Check if dependencies are installed
if ! python -c "import fastapi" 2>/dev/null; then
    echo "📥 Installing dependencies..."
    pip install -r requirements.txt
fi

# Check if models exist in latest folder
if [ ! -f "models/latest/stage1_model.joblib" ]; then
    echo "⚠️  Models not found. Training models (this may take 2-3 minutes)..."
    PYTHONPATH="src:api" python src/train.py --data data/Train_data.csv --models-dir models
    echo "✅ Models trained successfully!"
    echo ""
fi

# Start server
echo "🚀 Starting server..."
echo ""
echo "🌐 Web Interface: http://localhost:8000"
echo "📚 API Documentation: http://localhost:8000/docs"
echo "💚 Health Check: http://localhost:8000/health"
echo "Press Ctrl+C to stop the server"
echo ""

PYTHONPATH="src:api" uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
