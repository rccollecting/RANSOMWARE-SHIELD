import Link from "next/link";
import { Icon } from "@/components/Icon";

export default function NotFound() {
  return (
    <main className="auth-page">
      <div className="auth-card">
        <p className="brand-auth">
          <Icon name="shield" size={26} />
          Ransomware Shield
        </p>
        <h1>Página no encontrada</h1>
        <p>La dirección no existe en la consola.</p>
        <Link href="/" className="btn btn-primary">
          Volver al inicio
        </Link>
      </div>
    </main>
  );
}
