# SwapIt website (React + Vite)

A browser-only front end. The phone app is in `/app`. Both use the backend's `/api/v1`.

## Run

1. Start the backend from the project folder: `.\mvnw.cmd spring-boot:run`
2. In a second terminal:

       cd web
       npm install
       npm run dev

3. Open http://localhost:5173

## Deploy

`npm run build` writes the site to `dist/`.

- Set `VITE_API_URL` to the backend address before building.
- Add the site's address to `APP_CORS_ALLOWED_ORIGINS` on the backend.
- Configure the host to serve `index.html` for every path.

Google sign-in is not included yet.
