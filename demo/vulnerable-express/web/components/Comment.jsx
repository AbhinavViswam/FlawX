export default function Comment({ comment }) {
  // FX-JS-020: user-written HTML rendered without sanitizing.
  return <div className="comment" dangerouslySetInnerHTML={{ __html: comment.body }} />;
}
