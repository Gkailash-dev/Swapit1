import { useState } from 'react';

import { CameraIcon } from './Icons';

// Cloudinary makes a smaller, compressed copy when these settings are part of the address
const resized = (src, width) =>
  src.replace(/^(https?:\/\/res\.cloudinary\.com\/[^/]+\/image\/upload\/)/, `$1c_limit,w_${width},f_auto,q_auto/`);

/** Tries the small copy, then the original, then shows a placeholder. */
export default function Photo({ src, alt, width = 600 }) {
  const [failed, setFailed] = useState([]);
  const url = src && [resized(src, width), src].find((candidate) => !failed.includes(candidate));
  if (!url) {
    return (
      <div className="photo placeholder">
        <CameraIcon />
        <span>No photo</span>
      </div>
    );
  }
  return <img className="photo" src={url} alt={alt} loading="lazy" onError={() => setFailed((list) => [...list, url])} />;
}
