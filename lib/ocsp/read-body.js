/**
 * @param {import('node:http').IncomingMessage} response
 * @returns {Promise<Buffer>}
 */
export async function readBody (response) {
  const chunks = []
  for await (const chunk of response) chunks.push(chunk)
  return Buffer.concat(chunks)
}
