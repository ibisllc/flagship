// Jint (Windows Studio) throws on BigInt `&= |= ^= <<= >>=`, so expand them: `a >>= b` becomes `a = a >> b`,
// evaluating a member's object and key once.
module.exports = function expandCompound({ types: t }) {
  return {
    visitor: {
      AssignmentExpression(path) {
        const { operator, left, right } = path.node;
        if (!["&=", "|=", "^=", "<<=", ">>=", ">>>="].includes(operator)) return;
        let write = left;
        let read = t.cloneNode(left);
        if (t.isMemberExpression(left)) {
          const hold = (node) => {
            if (t.isIdentifier(node) || t.isThisExpression(node) || t.isNumericLiteral(node) || t.isStringLiteral(node)) return [node, t.cloneNode(node)];
            const id = path.scope.generateDeclaredUidIdentifier("c");
            return [t.assignmentExpression("=", id, node), t.cloneNode(id)];
          };
          const [object, objectAgain] = hold(left.object);
          const [property, propertyAgain] = left.computed ? hold(left.property) : [left.property, t.cloneNode(left.property)];
          write = t.memberExpression(object, property, left.computed);
          read = t.memberExpression(objectAgain, propertyAgain, left.computed);
        }
        path.replaceWith(t.assignmentExpression("=", write, t.binaryExpression(operator.slice(0, -1), read, right)));
      },
    },
  };
};
