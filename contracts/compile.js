const solc = require('solc'); const fs = require('fs'); const path = require('path');
const files = ['ValidationRegistryUpgradeable.sol','Bootstrap.sol'];
const sources = {}; for (const f of files) sources[f] = {content: fs.readFileSync(path.join(__dirname, f),'utf8')};
sources['ERC1967Proxy.sol'] = {content: 'pragma solidity ^0.8.20; import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";'};
const input = {language:'Solidity', sources, settings:{optimizer:{enabled:true,runs:200}, evmVersion:'cancun', viaIR:true, outputSelection:{'*':{'*':['abi','evm.bytecode.object']}}}};
const imp = p => { try { return {contents: fs.readFileSync(path.join(__dirname, 'node_modules', p),'utf8')}; } catch(e) { return {error:'not found '+p}; } };
const out = JSON.parse(solc.compile(JSON.stringify(input), {import: imp}));
const errs = (out.errors||[]).filter(e=>e.severity==='error'); if (errs.length) { console.error(errs.map(e=>e.formattedMessage).join('\n')); process.exit(1); }
const pick = (f,c) => ({abi: out.contracts[f][c].abi, bytecode: '0x'+out.contracts[f][c].evm.bytecode.object});
fs.writeFileSync(path.join(__dirname, 'build.json'), JSON.stringify({validation: pick('ValidationRegistryUpgradeable.sol','ValidationRegistryUpgradeable'), bootstrap: pick('Bootstrap.sol','Bootstrap'), proxy: pick('@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol','ERC1967Proxy')}) + '\n');
console.log('compiled', solc.version());
