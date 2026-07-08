// A seed list of very high-download packages. Not exhaustive -- used only as
// a comparison set to flag suspicious near-miss names (typosquatting /
// AI-hallucinated near-matches). Extend this over time or replace with a
// live top-N feed from the registry APIs.

export const POPULAR_NPM_PACKAGES: string[] = [
  "react", "react-dom", "lodash", "express", "axios", "chalk", "commander",
  "typescript", "webpack", "eslint", "prettier", "jest", "mocha", "chai",
  "moment", "dayjs", "uuid", "dotenv", "cors", "body-parser", "next",
  "vue", "vite", "rollup", "babel", "tailwindcss", "zod", "yup",
  "redux", "mongoose", "pg", "mysql2", "sequelize", "socket.io",
  "nodemon", "jsonwebtoken", "bcrypt", "multer", "passport", "helmet",
  "fast-glob", "glob", "semver", "yargs", "inquirer", "ora", "chalk",
];

export const POPULAR_PYPI_PACKAGES: string[] = [
  "requests", "numpy", "pandas", "flask", "django", "fastapi", "pytest",
  "boto3", "pyyaml", "click", "sqlalchemy", "pydantic", "scipy",
  "matplotlib", "pillow", "cryptography", "beautifulsoup4", "urllib3",
  "setuptools", "wheel", "pip", "certifi", "idna", "charset-normalizer",
  "jinja2", "markupsafe", "attrs", "packaging", "six", "python-dateutil",
];
