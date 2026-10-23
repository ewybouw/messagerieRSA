import { useState, useEffect } from 'react'
import './App.css'
import { api } from './api'

function App() {
  const [count, setCount] = useState(0)
  const [message, setMessage] = useState('api marche pas :(')

  useEffect(() => {
    api
      .get('/msg/hello')
      .then((response) => {
        setMessage(response.data.message);
      })
      .catch((error) => {
        console.error('Error fetching message:', error);
      });
  }, []);

  return (
    <div className='flex flex-col items-center justify-center min-h-screen text-white bg-gray-900'>
      <div className='flex flex-col rounded-lg p-8 bg-gray-800 shadow-md'>
        <p className='text-2xl mb-4'>ça marche bordel</p>
        <p className='text-lg mb-4'>{message}</p>
        <button className='px-4 py-2 bg-blue-500 rounded hover:bg-blue-600' onClick={() => setCount((count) => count + 1)}>
          count is {count}
        </button>
      </div>
    </div>
  )
}

export default App
