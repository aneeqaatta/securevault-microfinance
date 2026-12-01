from flask import Flask, render_template, request, redirect, url_for, abort

app = Flask(__name__)
# Placeholder data (fictional). On Day 3 this moves into SQLite.
CUSTOMERS = [
    {"id": "C-0001", "name": "Ayesha Khan",    "email": "ayesha.khan@example.com",    "phone": "0300-1234501", "city": "Rawalpindi", "monthly_income": 85000},
    {"id": "C-0002", "name": "Usman Tariq",    "email": "usman.tariq@example.com",    "phone": "0300-1234502", "city": "Islamabad",  "monthly_income": 120000},
    {"id": "C-0003", "name": "Fatima Noor",    "email": "fatima.noor@example.com",    "phone": "0300-1234503", "city": "Lahore",     "monthly_income": 64000},
    {"id": "C-0004", "name": "Hamza Malik",    "email": "hamza.malik@example.com",    "phone": "0300-1234504", "city": "Karachi",    "monthly_income": 97000},
    {"id": "C-0005", "name": "Zainab Raza",    "email": "zainab.raza@example.com",    "phone": "0300-1234505", "city": "Peshawar",   "monthly_income": 52000},
    {"id": "C-0006", "name": "Bilal Hussain",  "email": "bilal.hussain@example.com",  "phone": "0300-1234506", "city": "Islamabad",  "monthly_income": 110000},
    {"id": "C-0007", "name": "Hira Siddiqui",  "email": "hira.siddiqui@example.com",  "phone": "0300-1234507", "city": "Lahore",     "monthly_income": 73000},
    {"id": "C-0008", "name": "Imran Shah",     "email": "imran.shah@example.com",     "phone": "0300-1234508", "city": "Rawalpindi", "monthly_income": 58000},
]


@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    # Placeholder data. On Day 3 this will come from the database.
    stats = {
        "total_customers": 124,
        "total_applications": 87,
        "pending": 25,
        "approved": 52,
        "rejected": 14,
    }

    recent_activity = [
        {"time": "2026-12-01 09:42", "user": "officer.ahmed", "action": "Approved loan application #1042"},
        {"time": "2026-12-01 09:15", "user": "officer.ali", "action": "Rejected loan application #1041"},
        {"time": "2026-12-01 08:58", "user": "auditor.sara", "action": "Viewed customer record C-0017"},
        {"time": "2026-11-30 16:30", "user": "admin.bilal", "action": "Created new user account"},
        {"time": "2026-11-30 15:12", "user": "officer.ahmed", "action": "Viewed customer record C-0042"},
    ]

    return render_template(
        "dashboard.html", stats=stats, recent_activity=recent_activity
    )
    # Placeholder loan data (fictional). On Day 3 this moves into SQLite.
LOANS = [
    {"id": 1001, "customer_id": "C-0001", "amount": 150000, "purpose": "Small business stock", "applied_on": "2026-11-20", "status": "Pending"},
    {"id": 1002, "customer_id": "C-0002", "amount": 300000, "purpose": "Shop renovation",     "applied_on": "2026-11-18", "status": "Approved"},
    {"id": 1003, "customer_id": "C-0003", "amount": 80000,  "purpose": "Tailoring equipment", "applied_on": "2026-11-22", "status": "Pending"},
    {"id": 1004, "customer_id": "C-0004", "amount": 200000, "purpose": "Vehicle repair",      "applied_on": "2026-11-15", "status": "Rejected"},
    {"id": 1005, "customer_id": "C-0005", "amount": 50000,  "purpose": "Tuition fees",        "applied_on": "2026-11-25", "status": "Pending"},
    {"id": 1006, "customer_id": "C-0006", "amount": 250000, "purpose": "Inventory purchase",  "applied_on": "2026-11-10", "status": "Approved"},
    {"id": 1007, "customer_id": "C-0007", "amount": 120000, "purpose": "Home appliances",     "applied_on": "2026-11-27", "status": "Pending"},
    {"id": 1008, "customer_id": "C-0001", "amount": 60000,  "purpose": "Medical expenses",    "applied_on": "2026-10-30", "status": "Approved"},
]
# Placeholder activity log (fictional). On Day 3 the app will write these itself.
ACTIVITY_LOG = [
    {"time": "2026-12-01 09:42", "user": "officer.ahmed", "role": "Loan Officer",    "action": "Approved loan #1002"},
    {"time": "2026-12-01 09:15", "user": "officer.ali",   "role": "Loan Officer",    "action": "Rejected loan #1004"},
    {"time": "2026-12-01 08:58", "user": "auditor.sara",  "role": "Auditor",         "action": "Viewed customer record C-0001"},
    {"time": "2026-11-30 16:30", "user": "admin.bilal",   "role": "IT Administrator", "action": "Created user account officer.kamran"},
    {"time": "2026-11-30 15:12", "user": "officer.ahmed", "role": "Loan Officer",    "action": "Approved loan #1006"},
    {"time": "2026-11-29 11:05", "user": "officer.ali",   "role": "Loan Officer",    "action": "Approved loan #1008"},
]

# Placeholder staff accounts (fictional). Note: no passwords stored here.
USERS = [
    {"username": "officer.ahmed",  "full_name": "Ahmed Raza",   "role": "Loan Officer",     "status": "Active"},
    {"username": "officer.ali",    "full_name": "Ali Hassan",   "role": "Loan Officer",     "status": "Active"},
    {"username": "officer.kamran", "full_name": "Kamran Yousaf", "role": "Loan Officer",    "status": "Disabled"},
    {"username": "auditor.sara",   "full_name": "Sara Iqbal",   "role": "Auditor",          "status": "Active"},
    {"username": "admin.bilal",    "full_name": "Bilal Qureshi", "role": "IT Administrator", "status": "Active"},
    {"username": "ayesha.khan",    "full_name": "Ayesha Khan",  "role": "Customer",         "status": "Active"},
]



@app.route("/customers")
def customers():
    query = request.args.get("q", "").strip().lower()

    results = CUSTOMERS
    if query:
        results = [
            c for c in CUSTOMERS
            if query in c["name"].lower()
            or query in c["id"].lower()
            or query in c["email"].lower()
        ]

    return render_template("customers.html", customers=results, query=query)

@app.route("/customers/<customer_id>")
def customer_detail(customer_id):
    customer = next((c for c in CUSTOMERS if c["id"] == customer_id), None)

    if customer is None:
        abort(404)

    return render_template("customer_detail.html", customer=customer)
@app.route("/loans")
def loans():
    status = request.args.get("status", "").strip()

    # Build a lookup so we can show customer names: {"C-0001": "Ayesha Khan", ...}
    names = {c["id"]: c["name"] for c in CUSTOMERS}

    rows = []
    for loan in LOANS:
        if status and loan["status"] != status:
            continue
        row = dict(loan)  # copy, so we don't change the original
        row["customer_name"] = names.get(loan["customer_id"], "Unknown")
        rows.append(row)

    return render_template("loans.html", loans=rows, status=status)


@app.route("/loans/<int:loan_id>/decision", methods=["POST"])
def loan_decision(loan_id):
    decision = request.form.get("decision")

    # Never trust form data: only accept the two values we expect.
    if decision not in ("Approved", "Rejected"):
        abort(400)

    loan = next((item for item in LOANS if item["id"] == loan_id), None)
    if loan is None:
        abort(404)

    # Only pending applications can be decided.
    if loan["status"] == "Pending":
        loan["status"] = decision

    return redirect(url_for("loans"))

@app.route("/audit")
def audit():
    names = {c["id"]: c["name"] for c in CUSTOMERS}

    # Only loans that already have a decision.
    decisions = []
    for loan in LOANS:
        if loan["status"] != "Pending":
            row = dict(loan)
            row["customer_name"] = names.get(loan["customer_id"], "Unknown")
            decisions.append(row)

    return render_template("audit.html", decisions=decisions, activity=ACTIVITY_LOG)


@app.route("/users")
def users():
    return render_template("users.html", users=USERS)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            error = "Please enter both your username and password."
        else:
            # Real authentication comes in the security stage.
            error = "Invalid username or password."

    return render_template("login.html", error=error)


if __name__ == "__main__":
    app.run(debug=True)