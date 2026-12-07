# ScamLens AI — Intelligent Scam Investigation & Threat Intelligence Platform

**Problem Statement PS 02:** Suspicious Evidence & Scam Threat Analyzer

ScamLens AI is a dark-themed cybersecurity SaaS and Security Operations Center (SOC) investigation platform built on the MERN stack with dual AI orchestration (Gemini API + Groq API), interactive threat graph visualization (React Flow), risk telemetry charts (Recharts), and forensic PDF reporting (jsPDF).

---

## Project Architecture

```text
Project_vibeathon/
├── .gitignore
├── README.md
├── frontend/                         # React.js + Vite + Tailwind CSS client
│   ├── .env                          # Local frontend env (ignored by git)
│   ├── .env.example                  # Frontend env template
│   ├── eslint.config.js
│   ├── index.html                    # Inter & JetBrains Mono typography + dark shell
│   ├── package.json
│   ├── postcss.config.js
│   ├── tailwind.config.js            # SOC navy, accent & risk design tokens
│   ├── vite.config.js                # Vite config + @ alias + /api proxy
│   └── src/
│       ├── App.jsx                   # Router & top-level shell routes
│       ├── main.jsx                  # Application entry point
│       ├── assets/                   # Static images & brand assets
│       ├── components/
│       │   ├── charts/               # Recharts telemetry visualizations
│       │   ├── common/               # Empty states & shared UX patterns
│       │   ├── graph/                # React Flow threat entity graph components
│       │   ├── layout/               # AppLayout, Sidebar, TopBar
│       │   └── ui/                   # Design system primitives (Button, Card, RiskBadge, StatCard)
│       ├── context/                  # React context providers
│       ├── hooks/                    # Custom hooks (useHealthCheck, etc.)
│       ├── pages/                    # Route pages (DashboardPage, ModulePlaceholderPage)
│       ├── services/                 # Axios API client & endpoint services
│       ├── styles/
│       │   └── design-tokens.css     # Global dark SOC theme variables & utility classes
│       └── utils/                    # Class merging & risk styling helpers
└── backend/                          # Node.js + Express.js + Mongoose API
    ├── .env                          # Local backend env (ignored by git)
    ├── .env.example                  # Backend env template
    ├── package.json
    └── src/
        ├── app.js                    # Express middleware, security, routes & error handling
        ├── server.js                 # HTTP server bootstrap & graceful shutdown
        ├── config/
        │   ├── ai.js                 # Gemini & Groq SDK client factories
        │   ├── db.js                 # Mongoose connection & status helper
        │   └── env.js                # Centralized environment config
        ├── controllers/
        │   └── healthController.js   # /api/v1/health endpoint handler
        ├── middleware/
        │   ├── asyncHandler.js       # Async error forwarding wrapper
        │   ├── errorHandler.js       # Centralized JSON error middleware
        │   ├── notFound.js           # 404 handler
        │   └── rateLimiter.js        # Express rate limiting middleware
        ├── models/
        │   └── Investigation.js      # Base Mongoose schema for investigations
        ├── routes/
        │   ├── healthRoutes.js       # Health check route
        │   └── index.js              # API v1 route aggregator
        ├── services/
        │   ├── geminiService.js      # Gemini AI integration layer
        │   └── groqService.js        # Groq AI integration layer
        └── utils/
            ├── ApiError.js           # Operational error class
            ├── ApiResponse.js        # Standardized JSON response wrapper
            └── logger.js             # Structured console logger
```

---

## Design System Overview

- **Surfaces:** Deep navy canvas (`#050814`), primary panel (`#090E1F`), elevated card (`#111A33`), subtle `rgba(148, 163, 184, 0.12)` borders, and subtle SOC grid overlays.
- **Accents:** Electric Blue (`#3B82F6`) and Violet (`#8B5CF6`).
- **Semantic Risk Tokens:**
  - **High Risk:** Red (`#EF4444`)
  - **Medium Risk:** Amber (`#F59E0B`)
  - **Low Risk:** Green (`#10B981`)
- **Typography:** `Inter` (UI) + `JetBrains Mono` (IOCs, hashes, risk codes, telemetry).

---

## Setup & Running Locally

### 1. Configure Environment Variables

Copy the example environment files if needed (local `.env` files are pre-created for development):

- **Backend (`backend/.env`):**
  - `PORT=5000`
  - `CORS_ORIGIN=http://localhost:5173`
  - `MONGO_URI=mongodb://127.0.0.1:27017/scamlens_ai`
  - `GEMINI_API_KEY=<your-key>`
  - `GROQ_API_KEY=<your-key>`
- **Frontend (`frontend/.env`):**
  - `VITE_API_BASE_URL=http://localhost:5000/api/v1`

### 2. Install Dependencies

```bash
# Backend
cd backend
npm install

# Frontend
cd ../frontend
npm install
```

### 3. Start Development Servers

Run in two separate terminals:

```bash
# Terminal 1 — Backend API (http://localhost:5000)
cd backend
npm run dev

# Terminal 2 — Frontend Vite App (http://localhost:5173)
cd frontend
npm run dev
```

### 4. Verify Health Check

- Backend health endpoint: `GET http://localhost:5000/api/v1/health`
- Frontend SOC shell: `http://localhost:5173` (displays live API connectivity badge in the top bar)
