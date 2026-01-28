import React from "react"; import ReactDOM from "react-dom/client"; import App from "./App"; import "./index.css";
class ErrorBoundary extends React.Component {
  constructor(props) { super(props); this.state = { hasError: false, error: null }; }
  static getDerivedStateFromError(error) { return { hasError: true, error }; }
  componentDidCatch(error, errorInfo) { console.error("Uncaught error:", error, errorInfo); }
  render() {
    if (this.state.hasError) {
      return <div className="flex h-screen w-full items-center justify-center bg-black text-red-500 font-mono text-center p-10">SYSTEM FAILURE<br/>{this.state.error.toString()}</div>;
    }
    return this.props.children;
  }
}
ReactDOM.createRoot(document.getElementById("root")).render(<React.StrictMode><ErrorBoundary><App /></ErrorBoundary></React.StrictMode>);