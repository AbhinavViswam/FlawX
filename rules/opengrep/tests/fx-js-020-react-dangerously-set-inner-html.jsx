import DOMPurify from "dompurify";
import React from "react";

export function A({ html }) {
  // ruleid: fx-js-020-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function B({ post }) {
  // ruleid: fx-js-020-react-dangerously-set-inner-html
  return <article className="post" dangerouslySetInnerHTML={{ __html: post.body }} />;
}

export function C({ html }) {
  // ruleid: fx-js-020-react-dangerously-set-inner-html
  return React.createElement("div", { dangerouslySetInnerHTML: { __html: html } });
}

export function Ok1({ html }) {
  // ok: fx-js-020-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function Ok2() {
  // ok: fx-js-020-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: "<b>static</b>" }} />;
}

export function Ok3({ text }) {
  // ok: fx-js-020-react-dangerously-set-inner-html
  return <div>{text}</div>;
}
