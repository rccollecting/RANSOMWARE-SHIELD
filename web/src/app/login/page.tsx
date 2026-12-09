"use client";

import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { LoginForm } from "@/components/auth/AuthForms";

function LoginWithParams() {
  const params = useSearchParams();
  return <LoginForm expired={params.get("vencida") === "1"} />;
}

export default function LoginPage() {
  return (
    <Suspense fallback={<LoginForm />}>
      <LoginWithParams />
    </Suspense>
  );
}
