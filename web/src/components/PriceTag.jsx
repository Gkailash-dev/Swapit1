export default function PriceTag({ children, big = false }) {
  return <span className={big ? 'tag big' : 'tag'}>{children}</span>;
}
