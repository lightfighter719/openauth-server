
import { issuer } from "@openauthjs/openauth";

import {
  CloudflareStorage,
  type CloudflareStorageOptions,
} from "@openauthjs/openauth/storage/cloudflare";

import { PasswordProvider } from "@openauthjs/openauth/provider/password";
import { PasswordUI } from "@openauthjs/openauth/ui/password";
import { createSubjects } from "@openauthjs/openauth/subject";

import { object, string } from "valibot";

// OAuth configuration
const CLIENT_ID = "jessejesse-web";

// OpenAuth callback stays on the authentication Worker.
const REDIRECT_URI = "https://signin.jessejesse.com/complete";

// Final destination after successful authentication.
const HAWK_HOME = "https://hawk.jessejesse.com/";

// OpenAuth subject definition
const subjects = createSubjects({
  user: object({
    id: string(),
  }),
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const url = new URL(request.url);

    // Visiting the auth domain root starts authorization.
    if (url.pathname === "/") {
      const authorizationURL = new URL("/authorize", url.origin);

      authorizationURL.searchParams.set("client_id", CLIENT_ID);
      authorizationURL.searchParams.set("redirect_uri", REDIRECT_URI);
      authorizationURL.searchParams.set("response_type", "code");

      return Response.redirect(authorizationURL.toString(), 302);
    }

    // Redirect the browser to Hawk after OpenAuth completes.
    if (url.pathname === "/complete") {
      return Response.redirect(HAWK_HOME, 302);
    }

    return issuer({
      storage: CloudflareStorage({
        namespace: env.AUTH_STORAGE as CloudflareStorageOptions["namespace"],
      }),

      subjects,

      // Only allow the registered client and Worker callback.
      allow: async ({ clientID, redirectURI }) => {
        return (
          clientID === CLIENT_ID &&
          redirectURI === REDIRECT_URI
        );
      },

      // Email verification authentication.
      providers: {
        password: PasswordProvider(
          PasswordUI({
            sendCode: async (email, code) => {
              console.log(`Sending code ${code} to ${email}`);
            },
            copy: {
              input_code: "Code (check Worker logs)",
            },
          }),
        ),
      },

      // Login interface.
      theme: {
        title: "JesseJesse Auth",
        primary: "#0051c3",
        favicon: "https://workers.cloudflare.com/favicon.ico",
        logo: {
          dark: "https://imagedelivery.net/wSMYJvS3Xw-n339CbDyDIA/db1e5c92-d3a6-4ea9-3e72-155844211f00/public",
          light:
            "https://imagedelivery.net/wSMYJvS3Xw-n339CbDyDIA/fa5a3023-7da9-466b-98a7-4ce01ee6c700/public",
        },
      },

      // Create or retrieve the authenticated user.
      success: async (ctx, value) => {
        const userId = await getOrCreateUser(env, value.email);

        return ctx.subject("user", {
          id: userId,
        });
      },
    }).fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;

// Create a user in D1 or retrieve the existing user.
async function getOrCreateUser(
  env: Env,
  email: string,
): Promise<string> {
  const result = await env.AUTH_DB.prepare(
    `
    INSERT INTO user (email)
    VALUES (?)
    ON CONFLICT (email) DO UPDATE SET email = email
    RETURNING id;
    `,
  )
    .bind(email)
    .first<{ id: string }>();

  if (!result) {
    throw new Error(`Unable to process user: ${email}`);
  }

  console.log(`Found or created user ${result.id} with email ${email}`);

  return result.id;
}
