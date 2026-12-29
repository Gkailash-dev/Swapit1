import { useState } from 'react';

import Photo from './Photo';

export default function Gallery({ product }) {
  const [chosen, setChosen] = useState(null);
  const images = [product.image, ...(product.photos ?? []).map((p) => p.url)];
  const shown = images.includes(chosen) ? chosen : product.image;

  return (
    <div>
      <div className="detail-media">
        <Photo src={shown} alt={product.name} width={1400} />
      </div>
      {images.length > 1 && (
        <div className="thumbs">
          {images.map((src, i) => (
            <button type="button" key={src} aria-label={`Photo ${i + 1}`} aria-pressed={src === shown} onClick={() => setChosen(src)}>
              <Photo src={src} alt="" width={200} />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
