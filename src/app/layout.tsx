import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Third-Party MCP Server Inventory & Risk Scanner",
  description:
    "Audit MCP client configurations to inventory third-party servers, measure governance coverage, and flag over-privileged scopes.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
