# SwapIt app (React Native with Expo)

One app for phones and web. It talks to the Spring Boot backend through `/api/v1`.

## Run

1. Start the backend from the project folder: `.\mvnw.cmd spring-boot:run`
2. In a second terminal:

       cd app
       npm install
       npm start

3. Press `w` to open it in a browser, or scan the QR code with the **Expo Go** app.

A phone must be on the same Wi-Fi as the computer, and Windows Firewall must allow Java (port 8080) and Node.

## Settings

- `EXPO_PUBLIC_API_URL`: backend address, for example `https://your-app.up.railway.app`.
  Without it the app uses port 8080 on the computer running Expo.
- `APP_CORS_ALLOWED_ORIGINS` (backend): web addresses allowed to call the API.
  Default is `http://localhost:8082`. Add your domain when you deploy the web version.

## Who can change a product

The person who listed it can edit or delete it, and an admin can delete it. Products added before this
was recorded, or from the old web pages, have no owner. To give one to a user:

    UPDATE product SET owner_id = <user id> WHERE id = <product id>;

## Not included yet

Google sign-in. Use a username and password, or the old web page for Google.
