# Use of AI tools in projects

This policy applies to every project governed by the [project guidelines](README.md).
It uses the same `MUST` / `SHOULD` / `MAY` keywords as the guidelines.

## Summary

* AI MAY be used for research, explanations, documentation, the `Makefile`, tests, helper scripts, and throwaway prototypes that help you understand the problem.
* AI MUST NOT be used to write, complete, extend, or refactor the core of the submitted solution, whether through chat, code completion, or an agent.
* Every piece of code or text taken from elsewhere, including AI output, MUST be marked in the source and summarized in a `Use of AI` section of `README.md`. The section is mandatory even when AI was not used.
* You MUST be able to explain and defend the whole solution yourself.
* Unmarked or prohibited use of AI is a violation of the course rules with the same consequences as plagiarism.

## Definitions

* **AI tool**: any generative model or service that produces text or code, for example chat assistants, IDE code completion and inline suggestions, and agentic coding tools that edit files or run commands.
* **Core of the solution**: the code that implements the functionality the assignment requires, typically everything under the assignment's *Required functionality* and *Command-line interface* sections. The protocol logic, state handling, parsing, networking, and the program's own algorithms are always part of the core.
* **Supporting artifacts**: the `Makefile`, automated tests, documentation, helper scripts, and other files that are not the core.

The assignment MAY name further parts of the solution as core. When in doubt whether something is core, treat it as core.

## What is allowed

You MAY use AI tools as a learning and support aid, in particular for:

* research and orientation in the topic;
* explanations of concepts, protocols, standards, and error messages;
* reviewing your own code and pointing out defects, provided that you write every fix yourself;
* generating supporting artifacts: the `Makefile`, documentation text, unit or integration tests, helper scripts;
* proofreading and translating your documentation;
* small illustrative examples and throwaway prototypes that help you understand the problem. Such a prototype MUST NOT be submitted and MUST NOT be copied, in whole or in part, into the core of the solution.

In short: AI MAY help you learn, check ideas, and prepare the supporting parts. It MUST NOT solve the project for you.

## What is not allowed

You MUST NOT use AI tools on the core of the solution. In particular, AI MUST NOT:

* generate the core of the submitted code or any substantial part of it;
* design, complete, or extend the key implementation, whether in an agentic mode, in a chat ("write me an implementation of ..."), or through code completion and inline suggestions in the editor;
* refactor, rewrite, clean up, or "improve" submitted code. After such a step it is no longer possible to tell your work from the changes proposed by the tool.

Disable AI code completion in your editor while you work on core files.

## Marking taken-over content

Any code or text taken from elsewhere, including AI output, MUST be marked explicitly. This holds for supporting artifacts as well. Marking means:

* stating that the part was created with the help of an AI tool, and which one;
* delimiting clearly which part it is;
* describing briefly what the tool was used for.

Mark the code at the place where it is used, and summarize all uses in `README.md`.

Example marking in code:

```c
// This test helper was generated with the help of an AI tool (ChatGPT)
// and subsequently adapted by the author.
```

Example `Use of AI` section in `README.md`:

```markdown
## Use of AI

- AI (ChatGPT) was used for research on TCP congestion control.
- AI (GitHub Copilot) was used to draft the Makefile; the result was reviewed and adjusted.
- AI (Claude) was used to generate a simple test client in `tests/client.py`.
- AI was not used for the core of the solution.
```

The `Use of AI` section of `README.md` is mandatory. If no AI tool was used, the section MUST state that explicitly.

Marked content is still subject to the citation and licensing rules of the guidelines and remains your responsibility: you MUST understand it and be able to defend it.

## Basic rule

You MUST be able to:

* explain your solution on your own;
* defend every important piece of code;
* show that the core of the solution is your own work, for example through your repository history.

If this is not the case, the project is considered problematic regardless of whether it "somehow works". Every project is defended in person (see the [Evaluation](README.md#evaluation) section of the guidelines); the defence is where this is checked.

## Consequences

The following are violations of the course rules:

* unmarked use of AI tools;
* use of AI tools on the core of the solution;
* use of AI tools to refactor the submitted solution;
* inability to explain or defend the submitted solution.

In such a case the project MAY be rejected at the defence or awarded 0 points, and the case MAY be referred to the disciplinary committee, as with plagiarism.

## Purpose of these rules

The goal is not to ban AI. The goal is to make sure that the project is genuinely your work and that the defence matches what you have designed, implemented, and understood yourself. AI can be a useful companion while learning; it must not become the author of your project in your place.
