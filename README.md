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


---

## Who We Build ScamLens AI For

ScamLens AI is designed for:

- **Everyday users** who receive suspicious SMS messages, WhatsApp messages, emails, payment requests, or transaction alerts and need help understanding the warning signs.
- **Students and digital-safety educators** who want an accessible way to demonstrate common scam techniques and explain suspicious digital evidence.
- **Cybersecurity learners and investigators** who need a structured view of extracted indicators and possible links between scam reports.

The problem we address is that scam clues are often scattered across messages: a phone number may appear in one message, a UPI ID in another, and a suspicious domain in a third. Users may recognise one warning sign but struggle to connect the evidence or understand why it matters.

ScamLens AI brings those clues into one investigation workflow. Its analysis is intended to support informed decisions; it does not make a definitive legal finding or label a person as a criminal.

## How ScamLens AI Works

The intended investigation workflow is:

1. **Submit evidence:** Paste suspicious text and identify its source, such as WhatsApp, SMS, email, or a transaction alert.
2. **Extract indicators:** Identify supported digital entities, including phone numbers, email addresses, UPI IDs, URLs, domains, IP addresses, and relevant financial identifiers.
3. **Analyse warning signs:** Apply explainable pattern-based checks for tactics such as urgency, KYC requests, payment demands, impersonation, and suspicious links.
4. **Assess severity:** Calculate a heuristic risk score and show the indicators contributing to it. The score is a prioritisation aid, not a calibrated probability of fraud.
5. **Compare incidents:** Check extracted indicators against the platform's historical incident collection and show any matches.
6. **Investigate connections:** Explore relationships between the current evidence, extracted entities, and matching incidents in the Scam Network Intelligence Graph.
7. **Review and report:** Use the investigation summary and available report-generation workflow to communicate findings and safety recommendations.

## Signature Feature — Scam Network Intelligence Graph

The **Scam Network Intelligence Graph** is ScamLens AI's signature feature.

Traditional message checkers often stop after classifying a message as suspicious or safe. ScamLens AI is designed to go a step further by showing how pieces of digital evidence may be related.

The graph represents an investigation as connected entities, such as:

- Phone numbers and email addresses
- UPI IDs and other extracted financial handles
- Domains and URLs
- Impersonated organisations or services
- Historical scam incidents
- The current investigation

When an extracted identifier matches an entry in the historical incident collection, the graph can help the evaluator see the shared indicator and the related incident. Different node types use distinct visual styles, and selecting a node is intended to reveal its associated information.

This makes the investigation easier to explore and explain. A connection is an evidence match in the application's dataset; it should not, by itself, be interpreted as proof that an individual or organisation committed fraud.

## Vibe Log — Our Build Approach

We approached ScamLens AI as a practical threat-investigation product rather than a static dashboard.

- **Product direction:** We selected the Suspicious Evidence & Scam Threat Analyzer problem and focused on helping users move from an unstructured suspicious message to organised, explainable evidence.
- **Architecture:** We structured the project as a React/Vite frontend and a Node.js/Express backend, with MongoDB/Mongoose for persistence.
- **Interface:** We chose a dark Security Operations Center-inspired visual system, using clear risk colours, reusable interface components, and data visualisation suited to investigation work.
- **AI integration:** We designed service layers for Gemini and Groq, while keeping deterministic analysis as the fallback path so the core workflow is not dependent on an external AI provider.
- **Investigation experience:** We prioritised structured evidence, historical incident comparison, and the Scam Network Intelligence Graph as the central differentiator.
- **Development practice:** We used environment-based configuration, backend middleware, request handling, and a modular folder structure to keep the application maintainable.

We continue to validate the application through local testing and deployment checks. Features should be considered available to evaluators only when they are present and working in the deployed build.

## AI, Explainability, and Responsible Use

ScamLens AI combines deterministic checks with optional contextual AI assistance.

- Deterministic rules provide a repeatable baseline for identifying recognised patterns and calculating the displayed heuristic score.
- Gemini and Groq integrations are configured on the backend; provider credentials must remain server-side.
- AI-generated explanations are intended to interpret the structured investigation data, not to invent extracted identifiers or historical matches.
- If an AI provider is unavailable or no key is configured, the application should fall back gracefully to deterministic explanations where supported.
- A risk score is a heuristic signal, not a verified fraud probability.
- Historical demo incidents and sample evidence must be clearly identified as demonstration data. A dataset match is not proof of criminal activity.

## Security and Data Handling

Security is a core part of the project:

- API credentials and database connection strings belong in environment variables, never in frontend source code or committed `.env` files.
- Local `.env` files should be excluded through `.gitignore`; use the `.env.example` files as templates without real credentials.
- Gemini and Groq requests should be made by the backend so provider keys are not exposed to the browser.
- Suspicious URLs should be displayed as inert text and must not be opened automatically.
- User-submitted evidence should be validated and handled as untrusted input.
- Sensitive financial identifiers should be masked in the interface wherever practical.
- Analysis results should distinguish detected evidence, historical dataset matches, and AI-generated interpretation.

Do not submit real API keys, database credentials, private tokens, or personal evidence in the public repository.

## Demo and Evaluator Access

The deployed application is intended to let evaluators explore the project without creating an account. Use the public deployment link supplied with the submission.

For a reliable demonstration:

1. Open the deployed application.
2. Navigate to the evidence-analysis workflow.
3. Submit a sample suspicious message or use the in-app demonstration option if it is enabled.
4. Review the extracted indicators and threat assessment.
5. Inspect any historical incident matches and graph connections available for that investigation.

All fictional sample incidents must be treated as demonstration records, not real-world criminal reports.

**Live application:** Add your deployed Vercel URL here before submission.

**Public source repository:** Add your public GitHub repository URL here before submission.

## Hackathon Submission Checklist

The team confirms the following submission requirements:

- [x] **No Login Wall:** Evaluators can access the deployed Vercel application and test the available workflow without signing up.
- [x] **Public Repository and Clean Secrets:** The source repository is public, and real `.env` files, API keys, and other credentials are excluded from the committed code.
- [x] **Complete README:** This README documents the target users, project workflow, Vibe Log, and Scam Network Intelligence Graph signature feature.
- [x] **Original Work:** This repository represents our team's original project build, created after the Round 1 launch.

Before final submission, verify that the deployed URL and GitHub repository URL above are populated, that the live workflow is accessible in a private/incognito browser window, and that no credentials have been committed anywhere in the repository's Git history.

---

## Project Status and Limitations

ScamLens AI is being developed as a hackathon project. The architecture and workflow described here define the product direction; the exact capabilities available to evaluators depend on the current deployed build. Do not assume that a module is complete merely because it appears in the architecture or product description.

Threat scores are heuristic, historical demo incidents may be fictional, and AI explanations can be imperfect. Always verify important claims independently and avoid sharing unnecessary sensitive information.
