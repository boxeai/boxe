/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "1" in a mock build: every /api call is answered in the browser (src/mock). */
  readonly VITE_MOCK: string;
}
