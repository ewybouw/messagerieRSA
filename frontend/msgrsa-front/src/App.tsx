import { useState } from 'react'
import './App.css'

function App() {
  const [count, setCount] = useState(0)

  return (
    <div className='flex flex-col items-center justify-center min-h-screen text-white bg-gray-900'>
      <div className='flex flex-col rounded-lg p-8 bg-gray-800 shadow-md'>
        <p className='text-2xl mb-4'>ça marche bordel</p>
        <button className='px-4 py-2 bg-blue-500 rounded hover:bg-blue-600' onClick={() => setCount((count) => count + 1)}>
          count is {count}
        </button>
      </div>
    </div>
  )
}

export default App
