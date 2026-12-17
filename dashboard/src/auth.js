// Connexion par Keycloak (OIDC, flux « authorization code » + PKCE) avec l'adaptateur officiel.
// Le jeton d'accès reste en mémoire et est renouvelé avant chaque appel à l'agent.
import Keycloak from "keycloak-js";

let kc = null;
let ready = null;

/** Initialise Keycloak une seule fois ; reprend une session SSO existante sans redirection visible. */
export function keycloakFor(cfg) {
  if (!ready) {
    kc = new Keycloak({ url: cfg.keycloakUrl, realm: cfg.realm, clientId: cfg.clientId });
    ready = kc.init({
      onLoad: "check-sso",
      pkceMethod: "S256",
      checkLoginIframe: false,
      silentCheckSsoRedirectUri: `${window.location.origin}/silent-check-sso.html`,
    }).then(() => kc);
  }
  return ready;
}

export async function freshToken() {
  await kc.updateToken(30);
  return kc.token;
}

export const keycloakLogin = () => kc.login({ redirectUri: window.location.href });
export const keycloakLogout = () => kc.logout({ redirectUri: window.location.origin + "/" });
export const keycloakOrganisation = () => kc?.tokenParsed?.cti_org;
