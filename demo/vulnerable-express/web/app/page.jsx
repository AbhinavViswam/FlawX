import Comment from "../components/Comment";

export default function Page() {
  const comments = [{ id: 1, body: "<b>hello</b>" }];
  return (
    <main>
      {comments.map((c) => (
        <Comment key={c.id} comment={c} />
      ))}
    </main>
  );
}
