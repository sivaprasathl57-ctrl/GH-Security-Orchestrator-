import unittest
import os
import tempfile
import json
from backend.readme_generator import analyze_project_deeply, generate_dynamic_project_readme, generate_and_save_project_readme


class TestDynamicProjectReadmeGenerator(unittest.TestCase):
    def test_python_project_analysis_and_readme(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a mock Python FastAPI project
            with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
                f.write("fastapi==0.110.0\nuvicorn==0.28.0\npydantic==2.6.0\nsqlalchemy==2.0.0\n")
            with open(os.path.join(tmpdir, "main.py"), "w") as f:
                f.write("from fastapi import FastAPI\napp = FastAPI()\n")
            os.makedirs(os.path.join(tmpdir, "routers"), exist_ok=True)
            with open(os.path.join(tmpdir, "routers", "auth.py"), "w") as f:
                f.write("def login(): pass\n")

            meta = analyze_project_deeply(tmpdir)
            self.assertIn("Python", meta["languages"])
            self.assertIn("FastAPI", meta["frameworks"])
            self.assertEqual(meta["total_files"], 2)

            readme = generate_dynamic_project_readme(
                target_dir=tmpdir,
                repo_name="my-fastapi-service",
                author_name="Security Engineer",
                author_email="sec@example.com"
            )
            self.assertIn("MY-FASTAPI-SERVICE", readme)
            self.assertIn("Python", readme)
            self.assertIn("FastAPI", readme)
            self.assertIn("pip install -r requirements.txt", readme)

    def test_react_node_project_analysis_and_readme(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a mock React/Node.js project
            pkg_data = {
                "name": "cool-react-frontend",
                "description": "High performance React dashboard",
                "dependencies": {
                    "react": "^18.2.0",
                    "react-dom": "^18.2.0",
                    "tailwindcss": "^3.4.0"
                }
            }
            with open(os.path.join(tmpdir, "package.json"), "w") as f:
                json.dump(pkg_data, f)
            with open(os.path.join(tmpdir, "App.jsx"), "w") as f:
                f.write("export default function App() { return <h1>Hello</h1>; }")

            meta = analyze_project_deeply(tmpdir)
            self.assertIn("React", meta["frameworks"])
            self.assertIn("React (JSX)", meta["languages"])

            readme = generate_dynamic_project_readme(
                target_dir=tmpdir,
                repo_name="cool-react-frontend",
                author_name="Frontend Dev"
            )
            self.assertIn("COOL-REACT-FRONTEND", readme)
            self.assertIn("npm install", readme)
            self.assertIn("React", readme)

    def test_auto_save_readme(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "index.html"), "w") as f:
                f.write("<!DOCTYPE html><html><body><h1>Test</h1></body></html>")

            success, path, content = generate_and_save_project_readme(
                target_dir=tmpdir,
                repo_name="sample-web-portal"
            )
            self.assertTrue(success)
            self.assertTrue(os.path.exists(path))
            self.assertIn("SAMPLE-WEB-PORTAL", content)


if __name__ == "__main__":
    unittest.main()
