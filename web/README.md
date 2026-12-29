# SwapIt website (React + Vite)

The front end, built to use the backend’s `/api/v1`.

## Run

1. Start the backend from the project folder: `.\mvnw.cmd spring-boot:run`
2. In a second terminal:

       cd web
       npm install
       npm run dev

3. Open http://localhost:5173

## Features

Listings with up to 5 photos, categories, condition and price filters, search, nearest-first sorting,
saved items, in-app chat, WhatsApp contact, mark as sold, a profile page, and listing reports for admins.

Chat checks for new messages every few seconds. A much busier site would use WebSockets instead.

## Google sign-in

The "Continue with Google" button uses the backend's Google client. In Google Cloud Console, the client needs
`http://localhost:8080/login/oauth2/code/google` as an authorised redirect URI. If the website runs at another
address, set `APP_WEB_URL` on the backend.

## Check the code

    npm run lint
    npm run build

## Layout

- `src/pages`: one file per page
- `src/components`: shared pieces (header, listing card, dialogs, empty and error states)
- `src/styles.css`: colours, fonts and all styling

## Deploy

`npm run build` writes the site to `dist/`.

- Set `VITE_API_URL` to the backend address before building.
- Add the site's address to `APP_CORS_ALLOWED_ORIGINS` on the backend.
- Configure the host to serve `index.html` for every path.

Google sign-in is not included yet.
