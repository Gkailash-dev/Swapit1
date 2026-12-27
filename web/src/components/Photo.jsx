import { useState } from 'react';

import { CameraIcon } from './Icons';

/** Falls back to a placeholder when there is no picture or it fails to load. */
export default function Photo({ src, alt }) {
  const [broken, setBroken] = useState(null);
  if (!src || broken === src) {
    return (
      <div className="photo placeholder">
        <CameraIcon />
        <span>No photo</span>
      </div>
    );
  }
  return <img className="photo" src={src} alt={alt} loading="lazy" onError={() => setBroken(src)} />;
}
