import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import { useCallback, useEffect, useRef, useState } from 'react';

// OpenStreetMap needs no API key. Its free search allows light use only: one request per click, no autocomplete.
const SEARCH = 'https://nominatim.openstreetmap.org';
const START = [11.1, 78.7]; // Tamil Nadu

// Why the browser could not give a position, by GeolocationPositionError code
const LOCATE_ERRORS = {
  1: 'Location access is blocked. Allow it from the icon in the address bar, or tap the map.',
  2: 'Your device could not find its position. Search or tap the map instead.',
  3: 'Finding your position took too long. Try again, or tap the map.',
};

/** "Adyar, Chennai": the area and town only, so a seller's street is never published. */
function placeName(address = {}) {
  const area = address.suburb || address.neighbourhood || address.village || address.hamlet;
  const town = address.city || address.town || address.municipality || address.county || address.state_district;
  return [...new Set([area, town].filter(Boolean))].join(', ').slice(0, 100);
}

async function lookUp(path) {
  const response = await fetch(`${SEARCH}${path}&format=jsonv2&addressdetails=1&accept-language=en`);
  if (!response.ok) throw new Error();
  return response.json();
}

export default function LocationPicker({ onPick, onClose }) {
  const box = useRef(null);
  const map = useRef(null);
  const pin = useRef(null);
  const latest = useRef(0); // only the newest lookup may change the screen
  const [query, setQuery] = useState('');
  const [place, setPlace] = useState('');
  const [message, setMessage] = useState('Tap the map where the item can be collected.');

  const drop = useCallback((point) => {
    pin.current?.remove();
    pin.current = L.circleMarker(point, { radius: 10, color: '#1d1b16', weight: 3, fillColor: '#c8391f', fillOpacity: 1 }).addTo(map.current);
  }, []);

  const select = useCallback(async (point, note = '') => {
    const id = ++latest.current;
    drop(point);
    setPlace('');
    setMessage('Finding the area name…');
    try {
      const found = await lookUp(`/reverse?zoom=16&lat=${point.lat}&lon=${point.lng}`);
      if (id !== latest.current) return;
      const name = placeName(found.address);
      setPlace(name);
      setMessage(name ? `Selected: ${name}${note}` : 'No town found there. Tap somewhere else.');
    } catch {
      if (id === latest.current) setMessage('Could not get the area name. Try again, or type it yourself.');
    }
  }, [drop]);

  useEffect(() => {
    const created = L.map(box.current).setView(START, 7);
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a>',
    }).addTo(created);
    created.on('click', (event) => select(event.latlng.wrap()));
    map.current = created;
    return () => {
      latest.current += 1;
      created.remove();
      pin.current = null;
    };
  }, [select]);

  function goTo(point, zoom = 15, note = '') {
    map.current.setView(point, zoom);
    select(point, note);
  }

  async function search() {
    if (!query.trim()) return;
    const id = ++latest.current;
    setPlace('');
    setMessage('Searching…');
    try {
      const [first] = await lookUp(`/search?limit=1&q=${encodeURIComponent(query.trim())}`);
      if (id !== latest.current) return;
      if (!first) return setMessage('No place found with that name.');
      goTo(L.latLng(Number(first.lat), Number(first.lon)));
    } catch {
      if (id === latest.current) setMessage('Search is not available right now. Tap the map instead.');
    }
  }

  function locate() {
    if (!navigator.geolocation) return setMessage('Your browser cannot share your location.');
    const id = ++latest.current;
    setPlace('');
    setMessage('Getting your location…');
    navigator.geolocation.getCurrentPosition(
      ({ coords }) => {
        if (id !== latest.current) return;
        // Computers without GPS guess from Wi-Fi or the internet connection, sometimes kilometres off
        const rough = coords.accuracy > 500;
        const note = rough
          ? `. This is only approximate (within ${Math.max(1, Math.round(coords.accuracy / 1000))} km), so tap your exact area if it is wrong.`
          : '';
        goTo(L.latLng(coords.latitude, coords.longitude), rough ? 12 : 15, note);
      },
      ({ code }) => {
        if (id === latest.current) setMessage(LOCATE_ERRORS[code]);
      },
      { enableHighAccuracy: true, timeout: 20000 },
    );
  }

  return (
    <div className="picker">
      <div className="picker-search">
        <input
          type="search"
          aria-label="Search for a place"
          placeholder="Search a town or area"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== 'Enter') return;
            e.preventDefault(); // Enter must not submit the listing
            search();
          }}
        />
        <button type="button" className="btn ghost" onClick={search}>Find</button>
      </div>
      <div ref={box} className="picker-map" />
      <p className="picker-message" role="status">{message}</p>
      <div className="picker-actions">
        <button type="button" className="btn" disabled={!place} onClick={() => onPick(place, pin.current.getLatLng().wrap())}>Use this place</button>
        <button type="button" className="btn ghost" onClick={locate}>Use my location</button>
        <button type="button" className="btn text" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}
