# Academic References & Literature Review

**Course:** Information Systems Security (ISSC)  
**Project:** SecureScan / SecurePy — Explainable Static Application Security Testing Tool  
**Group:** GROUP – 09  
**Team Members:**  
- 2024IMT-79  
- 2024IMT-72  
- 2024IMT-60  
- 2024IMT-54  
- 2022IMT-64  

---

## 1. Primary Academic Literature

### [1] USENIX Security 2005 (Seminal Static Taint Paper)
- **Title:** Finding Security Vulnerabilities in Java Applications with Static Analysis
- **Authors:** V. Benjamin Livshits and Monica S. Lam (Stanford University)
- **Publication:** *Proceedings of the 14th USENIX Security Symposium*, pages 271–286, Baltimore, MD, August 2005.
- **Contribution to SecureScan:**
  This seminal paper introduced practical static taint analysis to detect user-input injection vulnerabilities (SQL Injection and Cross-Site Scripting). It formalized the concept of **Sources** (untrusted inputs), **Propagators** (operations transferring data), and **Sinks** (security-sensitive operations). SecureScan adapts this exact source-to-sink tracking paradigm to the Python Abstract Syntax Tree (AST).
- **BibTeX:**
  ```bibtex
  @inproceedings{livshits2005finding,
    title={Finding Security Vulnerabilities in Java Applications with Static Analysis},
    author={Livshits, V Benjamin and Lam, Monica S},
    booktitle={Proceedings of the 14th USENIX Security Symposium},
    pages={271--286},
    year={2005}
  }
  ```

---

### [2] IEEE Symposium on Security and Privacy (S&P 2010)
- **Title:** All You Ever Wanted to Know About Dynamic Taint Analysis and Forward Symbolic Execution (but Might Have Been Afraid to Ask)
- **Authors:** Edward J. Schwartz, Thanassis Avgerinos, and David Brumley (Carnegie Mellon University)
- **Publication:** *2010 IEEE Symposium on Security and Privacy (SP)*, pages 317–331, Oakland, CA, 2010.
- **Contribution to SecureScan:**
  Provides the mathematical formalization of taint state semantics ($\sigma : \text{Var} \to \{\text{Tainted}, \text{Untainted}\}$), operational transfer functions across assignments, and strict condition-based taint declassification/sanitization.
- **BibTeX:**
  ```bibtex
  @inproceedings{schwartz2010all,
    title={All You Ever Wanted to Know About Dynamic Taint Analysis and Forward Symbolic Execution (but Might Have Been Afraid to Ask)},
    author={Schwartz, Edward J and Avgerinos, Thanassis and Brumley, David},
    booktitle={2010 IEEE Symposium on Security and Privacy},
    pages={317--331},
    year={2010},
    organization={IEEE}
  }
  ```

---

### [3] ACM SIGPLAN PLDI 2009
- **Title:** TAJ: Effective Taint Analysis of Web Applications
- **Authors:** Omer Tripp, Marco Pistoia, Stephen J. Fink, Manu Sridharan, and Omri Weisman (IBM T.J. Watson Research Center)
- **Publication:** *ACM SIGPLAN Notices*, 44(6):87–97, June 2009.
- **Contribution to SecureScan:**
  Addressed real-world static analysis scalability and false-positive reduction by implementing context-aware sanitizer recognition and pointer aliasing.

---

### [4] Foundational Textbook
- **Title:** Secure Programming with Static Analysis
- **Authors:** Brian Chess and Jacob West
- **Publisher:** Addison-Wesley Professional, 2007.
- **Contribution to SecureScan:**
  Covers the design principles of static code review, Abstract Syntax Tree inspection patterns, and strategies to minimize developer friction caused by noisy SAST warnings.

---

## 2. Industry Security Standards & Frameworks

### [5] OWASP Top 10 (2021)
- **Standard:** Category A03:2021 – Injection
- **Organization:** Open Web Application Security Project (OWASP)
- **Description:**
  Identifies injection flaws as one of the most prevalent and critical risks facing modern web architectures. Emphasizes separating user data from commands via parameterized queries and safe evaluators.
- **URL:** [https://owasp.org/Top10/A03_2021-Injection/](https://owasp.org/Top10/A03_2021-Injection/)

---

### [6] MITRE Common Weakness Enumeration (CWE)
- **CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')**
  - Scope: Database query construction via string concatenation or unparameterized formatting.
  - URL: [https://cwe.mitre.org/data/definitions/89.html](https://cwe.mitre.org/data/definitions/89.html)
- **CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')**
  - Scope: Passing untrusted input to Python `eval()`, `exec()`, or dynamic compilers.
  - URL: [https://cwe.mitre.org/data/definitions/95.html](https://cwe.mitre.org/data/definitions/95.html)

---

### [7] CPython Language Specification
- **Standard:** PEP 339 – Design of the CPython Compiler & `ast` Standard Library
- **Organization:** Python Software Foundation
- **Description:**
  Defines the formal grammar and Abstract Syntax Tree visitor pattern (`ast.NodeVisitor`) used by SecureScan to inspect Python code safely without executing it.
- **URL:** [https://docs.python.org/3/library/ast.html](https://docs.python.org/3/library/ast.html)

---

### [8] Benchmarking Targets & Linters
- **Bandit:** AST-based security linter for Python by PyCQA / OpenSSF ([https://github.com/PyCQA/bandit](https://github.com/PyCQA/bandit))
- **Semgrep:** Lightweight static analysis engine for code searching and security scanning ([https://semgrep.dev/](https://semgrep.dev/))
