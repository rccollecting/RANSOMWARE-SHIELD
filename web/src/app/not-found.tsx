import Link from "next/link";

export default function NotFound() {
  return (
    <main className="auth-page">
      <div className="auth-card">
        <h1>Página no encontrada</h1>
        <p>La dirección no existe en la consola.</p>
        <Link href="/">Volver al inicio</Link>
      </div>
    </main>
  );
}
