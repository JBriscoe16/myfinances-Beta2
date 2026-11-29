# MyFinances TTU — Beta 2

ENGR 1340 | Project 2, Milestone 2

MyFinances TTU helps Texas Tech students keep track of monthly spending, budgets, and savings goals. This version keeps the team's original five page layouts and adds working browser-based features.

## Team and pages
- Muhammad Faizan — Home / Login (`index.html`)
- Isaac Akowanou — Sign Up (`signup.html`)
- Aaryan Lawand — Monthly Budgets (`budget.html`)
- Roman Pearson — Dashboard (`dashboard.html`)
- Jonathon Briscoe — Savings Goals (`goals.html`)
- Extra — Profile (`profile.html`)

## How to run
Run `python3 -m http.server 8000` from this folder, then open `http://localhost:8000`.

## How it works
Create an account on the Sign Up page and log in with your email and password. Your finances start blank unless you fill in optional startup budget values. Add expenses, income, budget limits, and savings goals through the provided controls. Each account has separate data saved on the same browser.

**Important:** This is a class project using browser-local storage and local password verification. It does not provide secure cross-device online accounts or a bank connection. Do not use a password that protects other accounts.

## GitHub Pages
Files can be published as a static website via GitHub Pages. Sign Up / Log In work within the same browser but do not synchronize accounts to other devices. GitHub Pages deployment should be configured by the team after review.

### Interface changes

Dashboard uses the main top navigation without a second sidebar. Account pages have shorter copy and a simple footer.
