## ReconForge

ReconForge is a modular Python-based reconnaissance automation framework designed for web application penetration testers and bug bounty hunters. It streamlines the reconnaissance phase by orchestrating industry-standard tools into a single workflow, reducing manual effort while maintaining a structured and repeatable methodology.It helps identify potential security issues in web applications. It combines tools like Subfinder, Nmap, Nuclei, and BBOT to collect information, scan targets, and generate reports. I also developed a dashboard to make scan results easier to view and manage

The framework automates subdomain enumeration, DNS resolution, live host detection, passive and active endpoint discovery, screenshot collection, lightweight vulnerability scanning, and incremental change detection. It also enforces target scope before executing scans, ensuring that only authorized assets are processed.

Instead of running multiple tools individually and manually organizing outputs, ReconForge generates a structured reconnaissance workspace for every target, making it easier to analyze attack surfaces, identify newly discovered assets, and prepare for further security testing.

The project is built with modularity in mind, allowing new reconnaissance modules and reporting capabilities to be integrated with minimal changes to the existing codebase.
