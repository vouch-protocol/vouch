import ShareButtons from '@/components/ShareButtons';
import siteConfig from '../../site.config.json';

/** The "Share this page" block at the foot of a page. `path` starts and ends with a slash. */
export default function ShareBlock({
  title,
  path,
  text,
  image,
}: {
  title: string;
  path: string;
  text?: string;
  image?: string;
}) {
  return (
    <section className="border-t border-rule">
      <div className="container-wide py-8">
        <ShareButtons label="Share this page" title={title} text={text} image={image} url={`${siteConfig.siteUrl}${path}`} />
      </div>
    </section>
  );
}
